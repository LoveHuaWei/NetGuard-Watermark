// ============================================================================
// NetGuard Watch v1 identity resolution and persistence for the SYSTEM service
// (WatermarkService.WatchV1.cs) - Task 7 of the realtime policy watch plan.
//
//   WatchV1ConsoleIdentitySource   resolves the REAL active console identity:
//                                  the active session comes from the existing
//                                  WTS helper semantics (WTSEnumerateSessions;
//                                  the deterministic selection prefers the active
//                                  console session, otherwise the SMALLEST
//                                  active sessionId - see WatchV1SessionSelection).
//                                  The username comes from
//                                  WTSQuerySessionInformation(WTSUserName) and
//                                  the logonId from GetTokenInformation on the
//                                  user token returned by WTSQueryUserToken
//                                  (TOKEN_STATISTICS.AuthenticationId), so
//                                  sessionId reuse by a new logon is detected
//                                  and SYSTEM never impersonates the user
//                                  through WindowsIdentity.GetCurrent(). A VALID
//                                  no-active-user identity (empty username,
//                                  sessionId 0, logonId 0) is returned ONLY
//                                  when the enumeration proved there is no
//                                  active session; every other failure
//                                  (enumeration, user token, name, statistics,
//                                  negative logon LUID) is UNRESOLVED (null)
//                                  so the tracker keeps the persisted identity
//                                  and a transient WTS failure never fabricates
//                                  a logout. The WTS/token P/Invokes are
//                                  declared PRIVATELY here (byte-identical to
//                                  WatermarkService.cs SessionHelper) so this
//                                  file also compiles into the Watch v1 client
//                                  test exe without WatermarkService.cs.
//   WatchV1RegistryIdentityStore   persists the 64-bit identityGeneration and
//                                  the last seen identity as ONE REG_SZ under
//                                  HKLM\SOFTWARE\NetGuard - machine state the
//                                  SYSTEM service writes and normal users can
//                                  only read, so a normal user can never lower
//                                  the local high-water. A missing or malformed
//                                  record has no baseline: the tracker enters
//                                  NeedsProvisioning instead of silently
//                                  resetting a high-water.
//   WatchV1CredentialProvider       READ-ONLY provisioned device credentials
//                                  (deviceId/keyId/>= 256-bit hex secret) from
//                                  the dedicated HKLM\SOFTWARE\NetGuard\
//                                  WatchV1Credentials SUBKEY (Task 14 creates
//                                  it with a SYSTEM/Administrators-only ACL;
//                                  normal users must NOT be able to read the
//                                  secret, unlike the root key). Missing,
//                                  partial, or malformed values read as not
//                                  provisioned (NeedsProvisioning). This
//                                  provider NEVER creates or writes a default
//                                  device secret; real provisioning is Task 14.
//   WatchV1RegistryTimeStore (Task 9) persists the trusted-time high-water
//                                  (spec 11.3: last authenticated serverTime
//                                  and adopted offset) as ONE non-secret REG_SZ
//                                  under the same HKLM\SOFTWARE\NetGuard root:
//                                  SYSTEM/Administrators write, normal users
//                                  read-only, identity/key rotation never resets
//                                  it. The APM transport/correlation/validator
//                                  components it feeds live in the shared
//                                  WatchV1Protocol.cs (compiled into the server
//                                  and the client test exe as well); the Task 10
//                                  WatchV1Supervisor state machine lives at the
//                                  end of this file.
//
// Compiled into WatermarkService.exe together with WatermarkService.cs AND into
// the Watch v1 client test exe together with StoragePaths.cs (NgStorage)
// (.NET 3.5 / C# 3: no Task/async/await, no System.Text.Json, no HttpClient,
// no RegistryView, no post-3.5 APIs). The real WTS token path and the HKLM ACL
// behaviour are verified live on the target machines in Task 15; the Task 7
// tests cover the fencing semantics with controlled fake sources.
// ============================================================================

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace NetGuard.Service
{
    /// <summary>
    /// Real active console identity through the existing WTS session helper.
    /// The deviceId is the provisioned device identity (Task 14 wiring will
    /// pass WatchV1Credential.DeviceId); the hostname is the machine name.
    /// </summary>
    public sealed class WatchV1ConsoleIdentitySource : IWatchV1IdentitySource
    {
        private readonly string _deviceId;

        public WatchV1ConsoleIdentitySource(string deviceId)
        {
            _deviceId = deviceId == null ? "" : deviceId;
        }

        public WatchV1Identity Read()
        {
            WatchV1Identity identity = new WatchV1Identity();
            identity.DeviceId = _deviceId;
            identity.Hostname = Environment.MachineName;
            int[] sessionIds;
            int[] sessionStates;
            try
            {
                // A VALID no-active-user identity (empty username, sessionId 0,
                // logonId 0) is reported ONLY when the enumeration succeeded and
                // proved there is no active session. Every other failure - the
                // enumeration itself, or the active session's user token, name,
                // or logon id - is UNRESOLVED (null): the tracker must keep the
                // persisted identity, so a transient WTS failure can never
                // fabricate a logout.
                if (!TryEnumerateSessions(out sessionIds, out sessionStates))
                    return null;
                int console = ConsoleSessionId();
                int active = WatchV1SessionSelection.SelectActiveSession(sessionIds, sessionStates, console);
                if (active < 0)
                    return identity;   // enumerated: determined there is no active session
                long logonId;
                if (!TryReadLogonId(active, out logonId))
                    return null;       // active session, token/statistics unreadable: unresolved
                if (logonId < 0)
                    return null;       // a negative logon LUID cannot be a legal fence value: unresolved
                string username = SessionUserName(active);
                if (username.Length == 0)
                    return null;       // active session without a readable user name: unresolved
                identity.Username = username;
                identity.SessionId = active;
                identity.LogonId = logonId;
                return identity;
            }
            catch
            {
                return null;   // any resolution failure is unresolved, never a faked logout
            }
        }

        private static int ConsoleSessionId()
        {
            uint console = WTSGetActiveConsoleSessionId();
            return console == 0xFFFFFFFF ? -1 : (int)console;
        }

        /// <summary>
        /// Enumerates all sessions. Returns false when enumeration itself fails
        /// (the caller must treat that as UNRESOLVED, not as "no active user" -
        /// the old raw-console fallback is gone because it cannot prove the
        /// session set). A successful enumeration with zero sessions is a valid
        /// "no active user" answer.
        /// </summary>
        private static bool TryEnumerateSessions(out int[] sessionIds, out int[] sessionStates)
        {
            sessionIds = new int[0];
            sessionStates = new int[0];
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int count = 0;
                if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buffer, out count))
                    return false;
                if (count < 0) count = 0;
                sessionIds = new int[count];
                sessionStates = new int[count];
                if (count == 0 || buffer == IntPtr.Zero) return true;
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                {
                    IntPtr item = (IntPtr)((long)buffer + ((long)i * size));
                    WTS_SESSION_INFO session =
                        (WTS_SESSION_INFO)Marshal.PtrToStructure(item, typeof(WTS_SESSION_INFO));
                    sessionIds[i] = session.SessionID;
                    sessionStates[i] = session.State;
                }
                return true;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    try { WTSFreeMemory(buffer); } catch { }
                }
            }
        }

        private static string SessionUserName(int sessionId)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int bytes = 0;
                if (!WTSQuerySessionInformation(IntPtr.Zero, (uint)sessionId, WTSUserName, out buffer, out bytes))
                    return "";
                if (buffer == IntPtr.Zero || bytes <= 1) return "";
                string name = Marshal.PtrToStringUni(buffer);
                return name == null ? "" : name.Trim();
            }
            catch
            {
                return "";
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    try { WTSFreeMemory(buffer); } catch { }
                }
            }
        }

        /// <summary>
        /// The logonId (logon session LUID) of the user logged on in the given
        /// session, through the real WTS user token: WTSQueryUserToken returns
        /// the user's primary token and GetTokenInformation(TokenStatistics)
        /// reports its AuthenticationId. SYSTEM's own identity is never used to
        /// impersonate the user.
        /// </summary>
        private static bool TryReadLogonId(int sessionId, out long logonId)
        {
            logonId = 0;
            IntPtr token = IntPtr.Zero;
            IntPtr info = IntPtr.Zero;
            try
            {
                if (!WTSQueryUserToken((uint)sessionId, out token))
                    return false;   // no logged-on user in this session
                uint length = 0;
                if (!GetTokenInformation(token, TokenStatisticsClass, IntPtr.Zero, 0, out length))
                    return false;
                int structSize = Marshal.SizeOf(typeof(TOKEN_STATISTICS));
                if (length < structSize) return false;
                info = Marshal.AllocHGlobal((int)length);
                if (!GetTokenInformation(token, TokenStatisticsClass, info, length, out length))
                    return false;
                TOKEN_STATISTICS statistics =
                    (TOKEN_STATISTICS)Marshal.PtrToStructure(info, typeof(TOKEN_STATISTICS));
                logonId = ToInt64(statistics.AuthenticationId);
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (info != IntPtr.Zero) Marshal.FreeHGlobal(info);
                if (token != IntPtr.Zero)
                {
                    try { CloseHandle(token); } catch { }
                }
            }
        }

        private static long ToInt64(LUID value)
        {
            return (long)(((ulong)value.HighPart << 32) | value.LowPart);
        }

        private const int WTSUserName = 5;
        private const int TokenStatisticsClass = 10;

        // WTS/token P/Invoke declared PRIVATELY here (byte-identical to the
        // service's SessionHelper in WatermarkService.cs) so this file also
        // compiles into the Watch v1 client test exe without WatermarkService.cs.
        // The service keeps using its own SessionHelper for the worker loop.

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool WTSEnumerateSessions(IntPtr hServer, int Reserved, int Version,
            out IntPtr ppSessionInfo, out int pCount);

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool WTSQuerySessionInformation(IntPtr hServer, uint sessionId,
            int wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public int SessionID;
            [MarshalAs(UnmanagedType.LPTStr)]
            public string pWinStationName;
            public int State; // WTS_CONNECTSTATE_CLASS: 0=Active 1=Connected 4=Disconnected
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(
            IntPtr tokenHandle,
            int tokenInformationClass,
            IntPtr tokenInformation,
            uint tokenInformationLength,
            out uint returnLength);

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public uint HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_STATISTICS
        {
            public LUID TokenId;
            public LUID AuthenticationId;
            public long ExpirationTime;
            public int TokenType;
            public int ImpersonationLevel;
            public uint PrivilegeCount;
            public LUID ModifiedId;
        }
    }

    /// <summary>
    /// Persists the identity generation high-water and the last seen identity
    /// as one REG_SZ value under HKLM\SOFTWARE\NetGuard. The service runs as
    /// SYSTEM and the key is writable only by SYSTEM/Administrators, so a
    /// normal user can read the fence but never lower it. A missing or
    /// malformed value has no baseline: NeedsProvisioning, never a silent
    /// reset. (On-site ACL verification is Task 15.)
    /// </summary>
    public sealed class WatchV1RegistryIdentityStore : IWatchV1IdentityStore
    {
        public const string ValueName = "WatchV1Identity";

        public WatchV1Identity Load()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(NgStorage.RegistryKeyPath, false))
                {
                    if (key == null) return null;
                    string text = key.GetValue(ValueName) as string;
                    if (text == null) return null;
                    return WatchV1IdentityCodec.Decode(text);
                }
            }
            catch
            {
                return null;
            }
        }

        public void Save(WatchV1Identity identity)
        {
            if (identity == null) throw new ArgumentNullException("identity");
            // One single-value write keeps the record atomic: a crash can never
            // leave a torn generation/identity pair, and the record only ever
            // moves forward (the tracker never writes a lower generation).
            using (RegistryKey key = Registry.LocalMachine.CreateSubKey(NgStorage.RegistryKeyPath))
            {
                if (key == null)
                    throw new InvalidOperationException("cannot open HKLM\\" + NgStorage.RegistryKeyPath + " for writing");
                key.SetValue(ValueName, WatchV1IdentityCodec.Encode(identity), RegistryValueKind.String);
            }
        }
    }

/// <summary>
/// Read-only provisioned device credentials from the dedicated
/// HKLM\SOFTWARE\NetGuard\WatchV1Credentials SUBKEY. Task 14 provisioning
/// creates that subkey with an ACL that allows SYSTEM/Administrators
/// READ/WRITE ONLY - normal users cannot read the secret (unlike the root
/// key HKLM\SOFTWARE\NetGuard, whose PolicyCache Guard/Overlay must keep
/// reading as normal users). The provider reads EXACTLY the value names
/// WatchDeviceId / WatchKeyId / WatchDeviceSecret (hex REG_SZ, >= 32 bytes
/// = 256 bits) and NEVER creates or writes any of them; the non-secret
/// WatchV1Identity record stays in the root key. Task 15 verifies on-site
/// that a normal user cannot read the secret.
/// TryRead() returns null exactly when the device is not provisioned. A
/// partial or malformed credential (missing keyId, invalid hex, secret
/// under 256 bits) reads as missing (fail closed), never as a weaker
/// usable secret.
///
/// The read goes through IWatchV1CredentialSubkeyReader so the pure
/// missing/partial/malformed rules are testable WITHOUT touching HKLM; the
/// production reader opens the subkey READ-ONLY (never CreateSubKey, never
/// SetValue - the interface has no write at all).
/// </summary>
public interface IWatchV1CredentialSubkeyReader
{
    /// <summary>
    /// Reads ONE value's raw REG_SZ text from the EXACT dedicated subkey. Returns false when
    /// the subkey does not exist (NeedsProvisioning); a missing value yields false + null text.
    /// </summary>
    bool TryReadValue(string valueName, out string text);
}

/// <summary>
/// The production registry reader: opens HKLM\SOFTWARE\NetGuard\WatchV1Credentials READ-ONLY
/// and resolves the exact value names. Never creates or writes keys or values.
/// </summary>
public sealed class WatchV1RegistryCredentialSubkeyReader : IWatchV1CredentialSubkeyReader
{
    public bool TryReadValue(string valueName, out string text)
    {
        text = null;
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
            NgStorage.RegistryKeyPath + "\\" + WatchV1CredentialProvider.CredentialSubKeyName, false))
        {
            if (key == null) return false;   // subkey not provisioned
            text = key.GetValue(valueName) as string;
            return true;
        }
    }
}

public sealed class WatchV1CredentialProvider : IWatchV1CredentialProvider
{
    public const string CredentialSubKeyName = "WatchV1Credentials";
    public const string DeviceIdValueName = "WatchDeviceId";
    public const string KeyIdValueName = "WatchKeyId";
    public const string DeviceSecretValueName = "WatchDeviceSecret";
    public const int MinSecretBytes = 32;   // at least 256 bits

    private readonly IWatchV1CredentialSubkeyReader _reader;

    public WatchV1CredentialProvider()
        : this(new WatchV1RegistryCredentialSubkeyReader())
    {
    }

    /// <summary>Test composition: the reader seam (the pure rules never touch HKLM).</summary>
    public WatchV1CredentialProvider(IWatchV1CredentialSubkeyReader reader)
    {
        _reader = reader ?? new WatchV1RegistryCredentialSubkeyReader();
    }

    public WatchV1Credential TryRead()
    {
        try
        {
            string deviceId;
            string keyId;
            string secretHex;
            if (!_reader.TryReadValue(DeviceIdValueName, out deviceId)) return null;   // subkey missing
            if (!_reader.TryReadValue(KeyIdValueName, out keyId)) return null;
            if (!_reader.TryReadValue(DeviceSecretValueName, out secretHex)) return null;
            if (string.IsNullOrEmpty(deviceId) || string.IsNullOrEmpty(keyId) || string.IsNullOrEmpty(secretHex))
                return null;
            byte[] secret = ParseHex(secretHex.Trim());
            if (secret == null || secret.Length < MinSecretBytes) return null;
            WatchV1Credential credential = new WatchV1Credential();
            credential.DeviceId = deviceId.Trim();
            credential.KeyId = keyId.Trim();
            credential.Secret = secret;
            return credential;
        }
        catch
        {
            return null;
        }
    }

        private static byte[] ParseHex(string text)
        {
            if (text.Length == 0 || text.Length % 2 != 0) return null;
            byte[] bytes = new byte[text.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                int high = HexDigit(text[i * 2]);
                int low = HexDigit(text[i * 2 + 1]);
                if (high < 0 || low < 0) return null;
                bytes[i] = (byte)((high << 4) | low);
            }
            return bytes;
        }

        private static int HexDigit(char value)
        {
            if (value >= '0' && value <= '9') return value - '0';
            if (value >= 'a' && value <= 'f') return value - 'a' + 10;
            if (value >= 'A' && value <= 'F') return value - 'A' + 10;
            return -1;
        }
    }

    /// <summary>
    /// Persists the trusted-time high-water (spec 11.3: the last authenticated
    /// serverTimeUtc and the adopted offset) as ONE non-secret REG_SZ machine
    /// value under HKLM\SOFTWARE\NetGuard, the same machine state the SYSTEM
    /// service already writes through WatchV1RegistryIdentityStore: a normal
    /// user can read the record but never write it, so the high-water can
    /// never be lowered by an unprivileged process. Identity or key rotation
    /// NEVER resets the record; a missing or malformed record has no baseline
    /// and is rebuilt only by the next full three-sample adoption. The tests
    /// never touch this store: they use isolated file fixtures.
    /// </summary>
    public sealed class WatchV1RegistryTimeStore : IWatchV1TimeStore
    {
        public const string ValueName = "WatchV1Time";

        public WatchV1TimeRecord Load()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(NgStorage.RegistryKeyPath, false))
                {
                    if (key == null) return null;
                    return WatchV1TimeRecord.Decode(key.GetValue(ValueName) as string);
                }
            }
            catch
            {
                return null;
            }
        }

        public void Save(WatchV1TimeRecord record)
        {
            if (record == null) throw new ArgumentNullException("record");
            // One single-value write keeps the record atomic: a crash can never
            // leave a torn serverTime/offset pair, and the record only ever
            // moves forward (the recovery never writes a lower high-water).
            using (RegistryKey key = Registry.LocalMachine.CreateSubKey(NgStorage.RegistryKeyPath))
            {
                if (key == null)
                    throw new InvalidOperationException("cannot open HKLM\\" + NgStorage.RegistryKeyPath + " for writing");
                key.SetValue(ValueName, WatchV1TimeRecord.Encode(record), RegistryValueKind.String);
            }
        }
    }

    // ========================================================================
    // Task 10: the Service Watch supervisor (spec 8.1/8.2 network state machine)
    //
    //   WatchV1SupervisorState  Starting / Watching / IdentityPending /
    //                          VersionFallback / Legacy / Revoked / Stopped.
    //                          IdentityPending and the degraded (version
    //                          fallback) mode coexist: while pending the state
    //                          reports IdentityPending and the requests run the
    //                          degraded version-poll/probe cycle.
    //   IWatchV1RandomSource /  the injectable uniform [0,1) source behind every
    //   WatchV1SystemRandomSource  jittered delay (shared backoff +-20% clamped
    //                          to 30 s, healthy version polls 2000..5000 ms,
    //                          204 reconnect stagger 200..1000 ms, watch probes
    //                          60000..90000 ms, 429 Retry-After +0..20% clamped
    //                          to 60 s). The tests script it; production uses
    //                          RNGCryptoServiceProvider.
    //   IWatchV1Scheduler /    the injectable one-shot scheduler: the supervisor
    //   IWatchV1SchedulerFactory  keeps an internal due-action list and arms the
    //                          scheduler for the EARLIEST due action only.
    //   WatchV1TimerSchedulerFactory wraps System.Threading.Timer for production.
    //   IWatchV1TransportFactory  builds the transport for a credential; the
    //                          supervisor re-reads the credentials on every
    //                          credential failure and rebuilds the transport only
    //                          when they actually changed (a key rotation).
    //   IWatchV1SupervisorLog  low-cardinality log/alarm hooks (fixed message
    //                          strings, never identity values or secrets).
    //   WatchV1Supervisor      Start/Stop/OnIdentityChanged/OnCompletion. At most
    //                          one policy network operation is ever in flight;
    //                          completions for superseded attempts are stale drops
    //                          (metric only); Timeout and Aborted completions of
    //                          the TRACKED attempt are handled terminals even
    //                          though they carry IsCurrent == false (Task 9
    //                          contract: the total-timeout timer and the explicit
    //                          Abort mark the attempt aborted BEFORE the
    //                          completion is delivered).
    //
    // Task 7 handoff: the supervisor owns the identity tracker (built over a
    // counting wrapper of the source so ONE Read feeds both the fence and the
    // unresolved health metrics). An UNRESOLVED source never advances or
    // persists, never churns the SafeBaseline, and alerts EXACTLY ONCE after
    // 5 continuous minutes. A forced Advance (a signed
    // endpoint_rebind_required) retries with the shared backoff until the
    // generation ACTUALLY increases - never treated as success while
    // unresolved.
    //
    // Compiled into WatermarkService.exe and the Watch v1 client test exe
    // (.NET 3.5 / C# 3: no Task/async/await, no System.Text.Json, no HttpClient,
    // no post-3.5 APIs). The wiring that STARTS it in production is DORMANT in
    // WatermarkService.cs until Task 13's full-bundle gate.
    // ========================================================================

    /// <summary>The supervisor network states (spec 8.1).</summary>
    public enum WatchV1SupervisorState
    {
        Starting = 0,
        Watching = 1,
        IdentityPending = 2,
        VersionFallback = 3,
        Legacy = 4,
        Revoked = 5,
        Stopped = 6
    }

    /// <summary>
    /// Low-cardinality log/alarm hooks. Implementations must never log identity
    /// values, secrets or response bodies - only the fixed message strings the
    /// supervisor passes (reason codes come from the protocol's closed set).
    /// </summary>
    public interface IWatchV1SupervisorLog
    {
        void Info(string message);
        void Alarm(string message);
    }

    /// <summary>The injectable uniform [0,1) random source behind every jittered delay.</summary>
    public interface IWatchV1RandomSource
    {
        double NextUnit();
    }

    /// <summary>Production random source over RNGCryptoServiceProvider.</summary>
    public sealed class WatchV1SystemRandomSource : IWatchV1RandomSource
    {
        // No using/Dispose: the .NET 3.5 RNGCryptoServiceProvider does not
        // implement IDisposable (see WatchV1RandomIds); a shared instance matches
        // the existing WatermarkServer.cs pattern.
        private static readonly RNGCryptoServiceProvider Rng = new RNGCryptoServiceProvider();

        public double NextUnit()
        {
            byte[] bytes = new byte[8];
            Rng.GetBytes(bytes);
            ulong value = 0;
            for (int i = 0; i < bytes.Length; i++) value = (value << 8) | bytes[i];
            return (double)value / (double)ulong.MaxValue;
        }
    }

    /// <summary>The scheduler callback: fired once after the armed delay.</summary>
    public delegate void WatchV1SchedulerFire();

    /// <summary>
    /// The injectable one-shot scheduler. Arm fires the callback ONCE after the
    /// given delay, replacing any prior arm; Disarm cancels it. The supervisor
    /// calls Arm/Disarm under its own lock; implementations must invoke the
    /// callback on a thread that may take that lock (never inline from Arm).
    /// </summary>
    public interface IWatchV1Scheduler
    {
        void Arm(long delayMs);
        void Disarm();
    }

    /// <summary>Creates the scheduler bound to one supervisor fire callback.</summary>
    public interface IWatchV1SchedulerFactory
    {
        IWatchV1Scheduler Create(WatchV1SchedulerFire onFire);
    }

    /// <summary>Production scheduler over a one-shot System.Threading.Timer.</summary>
    public sealed class WatchV1TimerSchedulerFactory : IWatchV1SchedulerFactory
    {
        public IWatchV1Scheduler Create(WatchV1SchedulerFire onFire)
        {
            return new WatchV1TimerScheduler(onFire);
        }

        private sealed class WatchV1TimerScheduler : IWatchV1Scheduler
        {
            private readonly WatchV1SchedulerFire _onFire;
            private Timer _timer;

            internal WatchV1TimerScheduler(WatchV1SchedulerFire onFire)
            {
                _onFire = onFire;
            }

            public void Arm(long delayMs)
            {
                if (delayMs < 1) delayMs = 1;
                Timer created = new Timer(FireOnce, null, delayMs, Timeout.Infinite);
                Timer old = _timer;
                _timer = created;
                if (old != null)
                {
                    try { old.Dispose(); } catch (Exception) { }
                }
            }

            public void Disarm()
            {
                Timer old = _timer;
                _timer = null;
                if (old != null)
                {
                    try { old.Dispose(); } catch (Exception) { }
                }
            }

            private void FireOnce(object state)
            {
                WatchV1SchedulerFire fire = _onFire;
                if (fire != null) fire();
            }
        }
    }

    /// <summary>
    /// Builds the transport for a credential (the keyId/secret sign every
    /// request). The supervisor re-reads the credentials on every credential
    /// failure and rebuilds the transport only when they actually changed.
    /// </summary>
    public interface IWatchV1TransportFactory
    {
        IWatchV1Transport Create(WatchV1Credential credential);
    }

    /// <summary>
    /// The Service transport endpoint. A verified policy may move it to host:port and persist
    /// that choice under ProgramData; a failed round on the migrated endpoint restores baked.
    /// Manually constructed test supervisors leave this disabled until they opt in explicitly.
    /// </summary>
    internal static class ServiceServerEndpoint
    {
        private static readonly object Sync = new object();
        private static bool _enabled;
        private static bool _initialized;
        private static string _bakedHost;
        private static int _bakedPort;
        private static string _currentHost;
        private static int _currentPort;
        private static bool _overrideActive;
        internal static string OverrideFilePathOverride;

        private static string OverrideFilePath()
        {
            if (!string.IsNullOrEmpty(OverrideFilePathOverride)) return OverrideFilePathOverride;
            return Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "NetGuard"), "server_endpoint.txt");
        }

        private static void EnsureInitializedLocked()
        {
            if (_initialized) return;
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
            _bakedHost = host;
            _bakedPort = port;
            _currentHost = host;
            _currentPort = port;
            _overrideActive = false;
            string value = ServerEndpointOverride.LoadOverride(OverrideFilePath());
            if (ServerEndpointOverride.TryParse(value, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port))
            {
                _currentHost = host;
                _currentPort = port;
                _overrideActive = true;
            }
            _initialized = true;
        }

        internal static string CurrentUrlBase()
        {
            lock (Sync)
            {
                _enabled = true;
                EnsureInitializedLocked();
                return "http://" + _currentHost + ":" + _currentPort.ToString(CultureInfo.InvariantCulture);
            }
        }

        internal static bool ApplyPolicyKv(string kv)
        {
            if (!_enabled || string.IsNullOrEmpty(kv)) return false;
            string[] lines = kv.Replace("\r\n", "\n").Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].TrimEnd('\r');
                if (!line.StartsWith("server_endpoint=", StringComparison.Ordinal)) continue;
                string value = line.Substring("server_endpoint=".Length);
                if (value.Length == 0) continue;
                string host;
                int port;
                if (!ServerEndpointOverride.TryParse(value, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port)) continue;
                lock (Sync)
                {
                    EnsureInitializedLocked();
                    if (_currentHost == host && _currentPort == port) return false;
                    _currentHost = host;
                    _currentPort = port;
                    _overrideActive = true;
                    ServerEndpointOverride.SaveOverride(OverrideFilePath(), host, port);
                    return true;
                }
            }
            return false;
        }

        internal static bool TransportFailed()
        {
            if (!_enabled) return false;
            lock (Sync)
            {
                EnsureInitializedLocked();
                if (!_overrideActive) return false;
                _currentHost = _bakedHost;
                _currentPort = _bakedPort;
                _overrideActive = false;
                ServerEndpointOverride.ClearOverride(OverrideFilePath());
                return true;
            }
        }

        internal static void ResetForTests(string filePath)
        {
            lock (Sync)
            {
                OverrideFilePathOverride = filePath;
                _enabled = true;
                _initialized = false;
                _overrideActive = false;
            }
        }

        internal static void DisableForTests()
        {
            lock (Sync)
            {
                OverrideFilePathOverride = null;
                _enabled = false;
                _initialized = false;
                _overrideActive = false;
            }
        }
    }

    /// <summary>The supervisor configuration (C# 3 object-initializer friendly).</summary>
    public sealed class WatchV1SupervisorConfig
    {
        public WatchV1SupervisorConfig()
        {
            UrlBase = "";
            WatchTimeoutMs = 28000;
            AllowLegacyInitial = false;
            ExplicitLegacy = false;
        }

        /// <summary>The absolute server origin, e.g. "http://20.8.254.1:8888" (no trailing '/').</summary>
        public string UrlBase { get; set; }
        /// <summary>The watch long-poll timeout, 25000..30000 (default 28000).</summary>
        public int WatchTimeoutMs { get; set; }
        /// <summary>Only a FIRST unsigned 404 before any v1 trust may enter Legacy (spec 6.3/10.2).</summary>
        public bool AllowLegacyInitial { get; set; }
        /// <summary>Explicit old mode: start directly in Legacy and never issue a v1 request.</summary>
        public bool ExplicitLegacy { get; set; }
    }

    /// <summary>
    /// The Service Watch supervisor (spec 8.1/8.2). One policy network operation
    /// in flight at any time, driven purely by transport completions and one
    /// one-shot scheduler - no blocking waits, no per-attempt threads. Thread-safe:
    /// every entry point takes the same gate (transport completions arrive on wire
    /// and timer threads).
    /// </summary>
    public sealed class WatchV1Supervisor
    {
        // ---- spec constants (public for the tests) ----

        /// <summary>Spec 8.1: the shared failure backoff bases 1, 2, 4, 8, 16, 30, 30... s.</summary>
        public static readonly long[] SharedBackoffMs = new long[] { 1000, 2000, 4000, 8000, 16000, 30000 };

        /// <summary>Shared backoff jitter: +-20%, clamped to this maximum.</summary>
        public const long BackoffMaxMs = 30000;
        public const double BackoffJitter = 0.2;

        /// <summary>Spec 8.2: healthy version polls wait uniformly 2000..5000 ms.</summary>
        public const long HealthyVersionMinMs = 2000;
        public const long HealthyVersionMaxMs = 5000;

        /// <summary>Spec 8.1: a valid 204 staggers the reconnect uniformly 200..1000 ms.</summary>
        public const long StaggerMinMs = 200;
        public const long StaggerMaxMs = 1000;

        /// <summary>Spec 8.2: degraded watch probes fire uniformly every 60..90 s.</summary>
        public const long ProbeMinMs = 60000;
        public const long ProbeMaxMs = 90000;

        /// <summary>Spec 8.2: three consecutive valid 200/204 watch responses exit the fallback.</summary>
        public const int WatchRecoveryValidResponses = 3;

        /// <summary>Spec 8.1: three consecutive network/5xx/auth failures enter the fallback.</summary>
        public const int FallbackFailureThreshold = 3;

        /// <summary>Spec 8.1: two consecutive invalid responses enter the fallback.</summary>
        public const int FallbackInvalidThreshold = 2;

        /// <summary>Spec 8.2: a 429 honors the signed Retry-After +0..20% jitter, clamped to 60 s.</summary>
        public const long RetryAfterMaxMs = 60000;
        public const double RetryAfterJitter = 0.2;

        /// <summary>Spec 8.2.5: auto requests never exceed one per 30 s while NeedsProvisioning.</summary>
        public const long ProvisioningPollMs = 30000;

        /// <summary>Spec 8.2.5: the tenth consecutive credential failure marks NeedsProvisioning.</summary>
        public const int CredentialFailureThreshold = 10;

        /// <summary>Task 7 handoff: alert once after 5 continuous unresolved-source minutes.</summary>
        public const long UnresolvedAlertMs = 300000;

        /// <summary>The 401 clock_skew retry spacing (the trusted-time series needs >= 1 s apart samples).</summary>
        public const long ClockSkewRetryMs = 1000;

        public const string WatchPath = "/api/policy/watch";
        public const string VersionPath = "/api/policy/version";
        public const string FullPolicyPath = "/api/policy";
        /// <summary>Task 11 (spec 6.1/11.1): the approval-gated re-registration endpoint.</summary>
        public const string RebindPath = "/api/devices/rebind";
        /// <summary>
        /// Task 11 (spec 8.1): the explicit per-origin HTTP connection capacity raised at Start -
        /// the .NET 3.5 default of two connections per host would serialize the long-polling Watch
        /// behind the independent heartbeat (and the later audit upload).
        /// </summary>
        public const int TransportConnectionCapacity = 4;   // watch 1 + heartbeat 1 + audit 1 + margin

        // ---- policy operation kinds ----
        private const int OpWatch = 0;
        private const int OpWatchProbe = 1;
        private const int OpVersion = 2;
        private const int OpFullPolicy = 3;
        private const int OpRebind = 4;

        // ---- failure classes ----
        private const int FailureNetwork = 0;
        private const int FailureAuth = 1;
        private const int FailureInvalid = 2;

        // ---- due action kinds (one instance per kind) ----
        private const int DueNextOperation = 0;
        private const int DuePollCredentials = 1;
        private const int DueUnresolvedAlertCheck = 2;
        private const int DueRetryAdvance = 3;

        private sealed class DueAction
        {
            internal readonly int Kind;
            internal long DueAtMs;

            internal DueAction(int kind, long dueAtMs)
            {
                Kind = kind;
                DueAtMs = dueAtMs;
            }
        }

        /// <summary>One in-flight policy operation: the attempt, its call, the op kind and the fence it was built with.</summary>
        private sealed class InFlightOp
        {
            internal readonly WatchV1Attempt Attempt;
            internal readonly WatchV1TransportCall Call;
            internal readonly int OpKind;
            internal readonly WatchV1Identity Identity;

            internal InFlightOp(WatchV1Attempt attempt, WatchV1TransportCall call, int opKind, WatchV1Identity identity)
            {
                Attempt = attempt;
                Call = call;
                OpKind = opKind;
                Identity = identity;
            }
        }

        /// <summary>
        /// The counting wrapper around the identity source: ONE source Read feeds
        /// both the tracker's fence and the supervisor's unresolved health metrics.
        /// </summary>
        private sealed class CountingIdentitySource : IWatchV1IdentitySource
        {
            private readonly IWatchV1IdentitySource _inner;
            private long _unresolved;

            internal CountingIdentitySource(IWatchV1IdentitySource inner)
            {
                _inner = inner;
            }

            internal long UnresolvedCount { get { return _unresolved; } }

            public WatchV1Identity Read()
            {
                WatchV1Identity identity = _inner.Read();
                if (identity == null) _unresolved++;
                return identity;
            }
        }

        private readonly WatchV1SupervisorConfig _config;
        internal Func<string> UrlBaseOverride = null;
        private readonly CountingIdentitySource _sourceProbe;
        private readonly WatchV1IdentityTracker _tracker;
        private readonly IWatchV1CredentialProvider _credentials;
        private readonly IWatchV1TransportFactory _transportFactory;
        private readonly WatchV1CacheWriter _cacheWriter;
        private readonly WatchV1CacheReader _cacheReader;
        private readonly IWatchV1UptimeClock _uptime;
        private readonly IWatchV1RandomSource _random;
        private readonly IWatchV1Scheduler _scheduler;
        private readonly IWatchV1SupervisorLog _log;
        private readonly object _gate = new object();
        private readonly List<DueAction> _due = new List<DueAction>(4);

        private WatchV1SupervisorState _state = WatchV1SupervisorState.Starting;
        private bool _degraded;                       // the version-fallback mode
        private bool _needsProvisioning;
        private bool _configErrorAlarmRaised;
        private bool _rebindRefusalAlarmed;            // Task 11: one refusal alarm per episode
        private bool _pendingEndpointRebind;            // Task 11: the endpoint change rides the approval-gated rebind op
        private WatchV1HeartbeatReporter _heartbeatReporter;   // Task 11: optional (null until attached)
        private WatchV1Credential _credential;
        private IWatchV1Transport _transport;
        private InFlightOp _inFlight;
        private WatchV1Identity _fence;                // the normalized identity + generation every request carries
        private WatchV1Tuple _applied = new WatchV1Tuple();
        private bool _v1TrustEstablished;
        private string _lastEndpointIp = "";
        private int _consecFailures;                  // shared backoff step + the umbrella failure count
        private int _consecInvalid;
        private int _consecCredentialFailures;
        private int _probeValid;                       // consecutive valid watch responses in the recovery hold
        private long _nextProbeDueMs = -1;
        private long _unresolvedStartMs = -1;
        private bool _unresolvedAlerted;
        private long _staleDrops;
        private long _abortedAtStop;

        public WatchV1Supervisor(WatchV1SupervisorConfig config,
            IWatchV1IdentitySource identitySource, IWatchV1IdentityStore identityStore,
            IWatchV1CredentialProvider credentialProvider, IWatchV1TransportFactory transportFactory,
            WatchV1CacheWriter cacheWriter, WatchV1CacheReader cacheReader,
            IWatchV1UptimeClock uptime, IWatchV1RandomSource random,
            IWatchV1SchedulerFactory schedulerFactory, IWatchV1SupervisorLog log)
        {
            if (config == null) throw new ArgumentNullException("config");
            if (string.IsNullOrEmpty(config.UrlBase))
                throw new ArgumentException("config.UrlBase is required", "config");
            if (!config.UrlBase.StartsWith("http://", StringComparison.Ordinal)
                && !config.UrlBase.StartsWith("https://", StringComparison.Ordinal))
                throw new ArgumentException("config.UrlBase must be an absolute http(s) URL", "config");
            if (config.UrlBase[config.UrlBase.Length - 1] == '/')
                throw new ArgumentException("config.UrlBase must not end with '/'", "config");
            if (config.WatchTimeoutMs < 25000 || config.WatchTimeoutMs > 30000)
                throw new ArgumentException("config.WatchTimeoutMs must be 25000..30000", "config");
            if (identitySource == null) throw new ArgumentNullException("identitySource");
            if (identityStore == null) throw new ArgumentNullException("identityStore");
            if (credentialProvider == null) throw new ArgumentNullException("credentialProvider");
            if (transportFactory == null) throw new ArgumentNullException("transportFactory");
            if (cacheWriter == null) throw new ArgumentNullException("cacheWriter");
            if (cacheReader == null) throw new ArgumentNullException("cacheReader");
            if (uptime == null) throw new ArgumentNullException("uptime");
            if (random == null) throw new ArgumentNullException("random");
            if (schedulerFactory == null) throw new ArgumentNullException("schedulerFactory");
            if (log == null) throw new ArgumentNullException("log");
            _config = config;
            _sourceProbe = new CountingIdentitySource(identitySource);
            _tracker = new WatchV1IdentityTracker(_sourceProbe, identityStore);
            _credentials = credentialProvider;
            _transportFactory = transportFactory;
            _cacheWriter = cacheWriter;
            _cacheReader = cacheReader;
            _uptime = uptime;
            _random = random;
            _log = log;
            _scheduler = schedulerFactory.Create(OnScheduledFired);
        }

        // ---- diagnostics (tests and later tasks) ----

        public WatchV1SupervisorState State
        {
            get { lock (_gate) { return _state; } }
        }

        /// <summary>True while the supervisor runs the degraded version-poll/probe cycle.</summary>
        public bool Degraded
        {
            get { lock (_gate) { return _degraded; } }
        }

        /// <summary>True when the device is marked NeedsProvisioning (no provisioned baseline, or the tenth credential failure).</summary>
        public bool NeedsProvisioning
        {
            get { lock (_gate) { return _needsProvisioning; } }
        }

        /// <summary>Consecutive valid watch responses in the current recovery hold (0..3).</summary>
        public int ProbeValidCount
        {
            get { lock (_gate) { return _probeValid; } }
        }

        /// <summary>The shared backoff step: consecutive failures since the last valid response.</summary>
        public int ConsecutiveFailures
        {
            get { lock (_gate) { return _consecFailures; } }
        }

        /// <summary>Consecutive credential failures since the last valid response or credential change.</summary>
        public int ConsecutiveCredentialFailures
        {
            get { lock (_gate) { return _consecCredentialFailures; } }
        }

        /// <summary>Total unresolved identity-source reads (the low-cardinality health metric).</summary>
        public long UnresolvedReadCount
        {
            get { lock (_gate) { return _sourceProbe.UnresolvedCount; } }
        }

        /// <summary>The current continuous unresolved interval duration, 0 when the source is resolved.</summary>
        public long CurrentUnresolvedDurationMs
        {
            get
            {
                lock (_gate)
                {
                    return _unresolvedStartMs < 0 ? 0 : _uptime.UptimeMs - _unresolvedStartMs;
                }
            }
        }

        /// <summary>Late/superseded completions that could never change any state.</summary>
        public long StaleDropCount
        {
            get { lock (_gate) { return _staleDrops; } }
        }

        /// <summary>Completions of the tracked attempt that arrived after Stop (shutdown bookkeeping).</summary>
        public long AbortedAtStopCount
        {
            get { lock (_gate) { return _abortedAtStop; } }
        }

        /// <summary>The current fence identity (a private clone), or null before the first resolution.</summary>
        public WatchV1Identity CurrentIdentity
        {
            get { lock (_gate) { return _fence == null ? null : _fence.Clone(); } }
        }

        /// <summary>The identity tracker (built over the counting source); Task 11+ heartbeat wiring reuses it.</summary>
        public WatchV1IdentityTracker Tracker
        {
            get { return _tracker; }
        }

        // ---- lifecycle ----

        /// <summary>
        /// Reads the trusted cache/high-water, resolves the identity and the
        /// credentials, then either immediately Watches with the trusted ready tuple,
        /// writes the identity-pending SafeBaseline and Watches with the empty tuple,
        /// enters Legacy (explicit mode only here), or waits for secure provisioning
        /// (no v1 request is EVER fabricated while the identity baseline or the
        /// credentials are missing - generation 0/1 is never used as fencing
        /// authority). Idempotent; a Stopped supervisor never restarts.
        /// </summary>
        public void Start()
        {
            lock (_gate)
            {
                if (_state != WatchV1SupervisorState.Starting) return;
                if (_config.ExplicitLegacy)
                {
                    ClearStyleSnapshotBestEffort("explicit legacy");
                    _state = WatchV1SupervisorState.Legacy;
                    _log.Info("watch supervisor: explicit legacy mode; the 30 s pull path owns the policy");
                    return;
                }
                // Task 11 (spec 8.1): raise the per-origin connection capacity BEFORE any transport
                // runs - the .NET 3.5 default of two connections per host would serialize the
                // long-polling Watch behind the independent heartbeat (and the later audit upload).
                // Explicit and local (ONE ServicePoint, never process-global), never unbounded
                // threads; a failure is alarmed, never silent (fix round 1 Minor).
                WatchV1ConnectionPolicy.RaiseCapacity(_config.UrlBase, TransportConnectionCapacity, _log);
                _log.Info("watch supervisor starting");
                ObserveIdentityForEngage();
            }
        }

        /// <summary>
        /// Stops: aborts the in-flight request (its local completion callbacks are
        /// invalidated), disarms every scheduled action and never reconnects. The
        /// tracked attempt's Aborted completion is shutdown bookkeeping only.
        /// </summary>
        public void Stop()
        {
            lock (_gate)
            {
                if (_state == WatchV1SupervisorState.Stopped) return;
                _state = WatchV1SupervisorState.Stopped;
                _due.Clear();
                Rearm();
                if (_transport != null)
                {
                    try { _transport.AbortCurrent(); } catch (Exception) { }
                }
                _log.Info("watch supervisor stopped");
                PushHeartbeatStateLocked();
            }
        }

        /// <summary>
        /// Task 11: attach the (optional) heartbeat reporter. Call BEFORE Start - the Task 13
        /// full-bundle gate wires the supervisor and the reporter together; attaching after an
        /// engage immediately pushes the engaged state (the reporter arms its startup beat).
        /// </summary>
        public void AttachHeartbeatReporter(WatchV1HeartbeatReporter reporter)
        {
            if (reporter == null) throw new ArgumentNullException("reporter");
            lock (_gate)
            {
                if (_heartbeatReporter != null)
                {
                    throw new InvalidOperationException("a heartbeat reporter is already attached");
                }
                _heartbeatReporter = reporter;
                if (Engaged)
                {
                    reporter.OnSupervisorState(_fence == null ? null : _fence.Clone(), true, _state);
                }
            }
        }

        /// <summary>
        /// Task 11: a valid signed device_revoked observed by the INDEPENDENT heartbeat transport
        /// stops the policy path immediately (spec 6.4) - the long-polling Watch could hold its
        /// response for another 28 s. Called by the reporter with NO reporter lock held.
        /// </summary>
        public void OnHeartbeatRevoked(string remoteEndpointIp)
        {
            lock (_gate)
            {
                if (_state == WatchV1SupervisorState.Stopped
                    || _state == WatchV1SupervisorState.Legacy
                    || _state == WatchV1SupervisorState.Revoked)
                {
                    return;
                }
                WatchV1Identity identity = _fence;
                if (identity == null) return;
                EnterRevokedLocked(identity,
                    string.IsNullOrEmpty(remoteEndpointIp) ? _lastEndpointIp : remoteEndpointIp);
            }
        }

        /// <summary>
        /// Task 11: push the supervisor state to the attached heartbeat reporter. Runs UNDER the
        /// supervisor gate: the reporter's hook only takes its own gate, stores the state and arms
        /// its scheduler - it never calls back into the supervisor (no lock cycle can form).
        /// </summary>
        private void PushHeartbeatStateLocked()
        {
            WatchV1HeartbeatReporter reporter = _heartbeatReporter;
            if (reporter == null) return;
            reporter.OnSupervisorState(_fence == null ? null : _fence.Clone(), Engaged, _state);
        }

        /// <summary>
        /// Task 12 (spec 9.2/7.1): a full-snapshot 200 carrying the optional negotiated
        /// heartbeatIntervalMs pushes it to the attached reporter (the reporter owns the
        /// adoption/clamp state). Runs UNDER the supervisor gate: the reporter's hook only takes
        /// its own gate and never calls back (no lock cycle can form). intervalMs &lt;= 0 means the
        /// response carried no field (the server switch is off) - nothing to push.
        /// </summary>
        private void PushHeartbeatIntervalLocked(long intervalMs)
        {
            WatchV1HeartbeatReporter reporter = _heartbeatReporter;
            if (reporter == null || intervalMs <= 0) return;
            reporter.OnNegotiatedIntervalMs(intervalMs);
        }

        /// <summary>
        /// The session-change entry (logon/logoff/unlock/RDP connect/disconnect
        /// all land here): re-resolves the identity and enters the pending flow ONLY
        /// when the normalized identity actually changed - a same-identity unlock
        /// or reconnect never manufactures a revision. An unresolved source never
        /// advances/persists and never churns the SafeBaseline.
        /// </summary>
        public void OnIdentityChanged()
        {
            lock (_gate) { ObserveIdentity(); }
        }

        // ---- identity resolution ----

        private void ObserveIdentityForEngage()
        {
            long before = _sourceProbe.UnresolvedCount;
            WatchV1Identity observed = _tracker.ReadCurrent();
            if (_sourceProbe.UnresolvedCount > before)
            {
                NoteUnresolvedRead();
                EngageNeedsProvisioning("identity-unresolved");
                return;
            }
            NoteResolvedRead();
            Engage(observed);
        }

        private void ObserveIdentity()
        {
            if (_state == WatchV1SupervisorState.Stopped
                || _state == WatchV1SupervisorState.Legacy
                || _state == WatchV1SupervisorState.Revoked)
            {
                return;   // Legacy/Revoked make no identity-pending guarantees
            }
            long before = _sourceProbe.UnresolvedCount;
            WatchV1Identity observed = _tracker.ReadCurrent();
            if (_sourceProbe.UnresolvedCount > before)
            {
                NoteUnresolvedRead();   // metric + the one-shot 5-minute alarm
                return;
            }
            NoteResolvedRead();
            if (!Engaged)
            {
                ObserveIdentityForEngage();   // a resolved read while waiting: try to engage now
                return;
            }
            if (observed == null || !observed.Provisioned || observed.IdentityGeneration < 1) return;
            if (SameFenceGeneration(_fence, observed)) return;   // same-identity unlock: no revision
            BeginPending(observed);
        }

        private void NoteUnresolvedRead()
        {
            if (_unresolvedStartMs < 0)
            {
                _unresolvedStartMs = _uptime.UptimeMs;
                _unresolvedAlerted = false;
                AddDue(DueUnresolvedAlertCheck, _unresolvedStartMs + UnresolvedAlertMs);
                _log.Info("watch identity source unresolved; the session fence is paused");
            }
        }

        private void NoteResolvedRead()
        {
            _unresolvedStartMs = -1;
            _unresolvedAlerted = false;
        }

        private void RunUnresolvedAlertCheck()
        {
            if (_unresolvedStartMs >= 0 && !_unresolvedAlerted)
            {
                _unresolvedAlerted = true;
                _log.Alarm("watch identity source unresolved for over 5 continuous minutes; sessions fence is paused");
            }
        }

        // ---- engagement ----

        private bool Engaged
        {
            get
            {
                return _transport != null
                    && (_state == WatchV1SupervisorState.Watching
                        || _state == WatchV1SupervisorState.IdentityPending
                        || _state == WatchV1SupervisorState.VersionFallback);
            }
        }

        private void EngageNeedsProvisioning(string reason)
        {
            if (!_needsProvisioning)
            {
                _needsProvisioning = true;
                _log.Info("watch supervisor waiting for secure provisioning: " + reason);
            }
            AddDue(DuePollCredentials, _uptime.UptimeMs + ProvisioningPollMs);
        }

        private void PollCredentials()
        {
            if (Engaged || _state == WatchV1SupervisorState.Stopped
                || _state == WatchV1SupervisorState.Legacy
                || _state == WatchV1SupervisorState.Revoked)
            {
                return;
            }
            ObserveIdentityForEngage();   // at most one poll per 30 s (the due action is single-instance)
        }

        private void Engage(WatchV1Identity observed)
        {
            if (Engaged) return;
            if (observed == null || !observed.Provisioned || observed.IdentityGeneration < 1)
            {
                EngageNeedsProvisioning("identity-baseline");
                return;
            }
            WatchV1Credential credential = TryReadCredentials();
            if (credential == null)
            {
                EngageNeedsProvisioning("credentials");
                return;
            }
            IWatchV1Transport transport;
            try
            {
                transport = _transportFactory.Create(credential);
            }
            catch (Exception ex)
            {
                _log.Info("watch transport creation failed: " + ex.GetType().Name);
                EngageNeedsProvisioning("transport");
                return;
            }
            _transport = transport;
            _credential = credential;
            _needsProvisioning = false;
            WatchV1CacheSnapshot cache = ReadVerifiedCache();
            if (cache != null && CacheProvesV1Trust(cache)) _v1TrustEstablished = true;
            if (cache != null && cache.State == WatchV1CacheState.Revoked
                && cache.IdentityGeneration == observed.IdentityGeneration)
            {
                // still revoked for the CURRENT identity: only secure reprovisioning
                // (Task 14) can change the identity/generation and leave this state
                _fence = observed.Clone();
                _state = WatchV1SupervisorState.Revoked;
                _log.Info("watch supervisor: local cache revoked for the current identity; waiting for reprovisioning");
                PushHeartbeatStateLocked();
                return;
            }
            bool readyForFence = cache != null
                && cache.State == WatchV1CacheState.Ready
                && IsV1ReadySource(cache.Source)
                && cache.IdentityGeneration == observed.IdentityGeneration;
            if (readyForFence)
            {
                // usable Watch trust: watch immediately with the full tuple
                _fence = observed.Clone();
                _applied = TupleFromSnapshot(cache);
                _state = WatchV1SupervisorState.Watching;
                _log.Info("watch supervisor engaged: watching with the trusted ready tuple");
                PushHeartbeatStateLocked();
                BeginOp(OpWatch);
                return;
            }
            // no usable v1 tuple for the current fence: identity-pending (the fixed
            // order is baseline write BEFORE the first request, then the empty-tuple
            // watch - spec 8.4 / 10.1)
            BeginPending(observed);
        }

        /// <summary>
        /// Enters identity-pending: abort the local old request, advance the fence,
        /// write the SafeBaseline (BEFORE any new-identity request), then request with
        /// the EMPTY applied tuple until a signed 200 for the new identity with an
        /// independently verified hash arrives. A 204 can never clear pending.
        /// </summary>
        private void BeginPending(WatchV1Identity newIdentity)
        {
            // cancel the local old request first: its late completion is a stale drop
            if (_inFlight != null)
            {
                _inFlight = null;
                if (_transport != null)
                {
                    try { _transport.AbortCurrent(); } catch (Exception) { }
                }
            }
            _fence = newIdentity.Clone();
            _applied = EmptyTuple();
            _probeValid = 0;
            try
            {
                _cacheWriter.WriteIdentityPending(_fence, _lastEndpointIp);
            }
            catch (Exception ex)
            {
                // the HKLM baseline write failed: alarm (the consumers keep the old
                // wire) and still converge through the network - the ready write is a
                // separate, later write
                _log.Alarm("watch identity-pending SafeBaseline write failed: " + ex.GetType().Name);
            }
            _state = WatchV1SupervisorState.IdentityPending;
            _log.Info("watch supervisor: identity changed; identity-pending SafeBaseline written");
            PushHeartbeatStateLocked();
            RunNextPolicyOperation();
        }

        /// <summary>
        /// A signed endpoint_rebind_required or endpoint_forbidden (spec 6.4/11.1): the endpoint
        /// change is real but invisible to the local source, so a FORCED Advance. While the source is
        /// unresolved the advance retries with the shared backoff until the generation ACTUALLY
        /// increases - an unresolved advance is never treated as success. Task 11: the retry after the
        /// advance rides the APPROVAL-GATED rebind op (/api/devices/rebind), never the plain watch -
        /// a higher generation alone cannot expand the endpoint binding (普通 Watch 不能扩大绑定);
        /// a refused rebind keeps the pending SafeBaseline and the bounded rebind retries.
        /// </summary>
        private void EnterPendingViaAdvance()
        {
            _pendingEndpointRebind = true;
            long fenceGeneration = _fence == null ? 0 : _fence.IdentityGeneration;
            long before = _sourceProbe.UnresolvedCount;
            WatchV1Identity advanced = _tracker.Advance();
            bool unresolved = _sourceProbe.UnresolvedCount > before;
            if (unresolved)
            {
                NoteUnresolvedRead();
            }
            else
            {
                NoteResolvedRead();
            }
            if (!unresolved && advanced != null && advanced.Provisioned
                && advanced.IdentityGeneration > fenceGeneration)
            {
                BeginPending(advanced);
                return;
            }
            if (!unresolved && advanced != null && !advanced.Provisioned)
            {
                if (!Engaged) EngageNeedsProvisioning("identity-baseline");
                return;
            }
            _consecFailures++;
            long delay = ApplyProvisioningFloor(BackoffDelay(_consecFailures));
            AddDue(DueRetryAdvance, _uptime.UptimeMs + delay);
        }

        // ---- the policy operation cycle ----

        private void RunNextPolicyOperation()
        {
            if (_inFlight != null) return;   // at most one policy network operation in flight
            if (_state == WatchV1SupervisorState.Stopped
                || _state == WatchV1SupervisorState.Legacy
                || _state == WatchV1SupervisorState.Revoked)
            {
                return;
            }
            if (_transport == null || _fence == null) return;
            if (_pendingEndpointRebind)
            {
                // Never carry the old tenant/server's user-scoped style across a rebind.
                ClearStyleSnapshotBestEffort("rebind");
                // Task 11: the endpoint-change unlock rides the approval-gated rebind op until it
                // succeeds - the plain watch would 403 endpoint_forbidden forever (the fence never
                // expands the endpoint binding at any generation).
                BeginOp(OpRebind);
                return;
            }
            if (_degraded)
            {
                if (_probeValid > 0)
                {
                    BeginOp(OpWatchProbe);   // recovery hold: stay in Watch until three valid responses
                    return;
                }
                if (_nextProbeDueMs >= 0 && _uptime.UptimeMs >= _nextProbeDueMs)
                {
                    _nextProbeDueMs = -1;
                    BeginOp(OpWatchProbe);
                    return;
                }
                BeginOp(OpVersion);
                return;
            }
            BeginOp(OpWatch);   // Watching (full tuple) or IdentityPending (empty tuple)
        }

        private WatchV1TransportCall BuildCall(int opKind)
        {
            WatchV1TransportCall call = new WatchV1TransportCall();
            call.Method = "GET";
            call.UrlBase = UrlBaseOverride == null ? _config.UrlBase : UrlBaseOverride();
            call.DeviceId = _fence.DeviceId;
            call.Hostname = _fence.Hostname;
            call.Username = _fence.Username;
            call.SessionId = _fence.SessionId;
            call.LogonId = _fence.LogonId;
            call.IdentityGeneration = _fence.IdentityGeneration;
            call.AppliedTuple = CloneTuple(_applied);
            if (opKind == OpWatch || opKind == OpWatchProbe)
            {
                call.Path = WatchPath;
                call.TimeoutMs = _config.WatchTimeoutMs;
            }
            else if (opKind == OpVersion)
            {
                call.Path = VersionPath;
                call.TimeoutMs = 0;
            }
            else if (opKind == OpFullPolicy)
            {
                call.Path = FullPolicyPath;
                call.TimeoutMs = 0;
            }
            else
            {
                // Task 11 fix round 1 (C1/spec 6.1/11.1): the approval-gated rebind is a POST
                // carrying ALL common fields - including the attempt-derived correlation triple -
                // in the JSON top level; the URL is ONLY the base+path. The body is built by the
                // transport AFTER the attempt ids are allocated (call.BodyFactory).
                call.Method = "POST";
                call.Path = RebindPath;
                call.TimeoutMs = 0;
                WatchV1Identity rebindFence = _fence;
                WatchV1Tuple rebindApplied = CloneTuple(_applied);
                call.BodyFactory = delegate(WatchV1Attempt attempt)
                {
                    return BuildRebindBody(rebindFence, rebindApplied,
                        attempt.ClientWatchId, attempt.Id, attempt.RequestSeq);
                };
            }
            return call;
        }

        /// <summary>
        /// Task 11 fix round 1 (C1): the rebind POST body - ALL common fields (including the
        /// attempt-derived correlation triple) in the JSON top level; the applied tuple travels
        /// under its own same-name fields (the CURRENT local tuple, empty while endpoint-rebind
        /// pending).
        /// </summary>
        private static byte[] BuildRebindBody(WatchV1Identity fence, WatchV1Tuple applied,
            string clientWatchId, string requestId, long requestSeq)
        {
            WatchV1Tuple tuple = applied == null ? new WatchV1Tuple() : applied;
            StringBuilder b = new StringBuilder(384);
            b.Append("{\"watchVersion\":1");
            b.Append(",\"deviceId\":").Append(WatchV1ClientJson.Text(fence.DeviceId));
            b.Append(",\"hostname\":").Append(WatchV1ClientJson.Text(fence.Hostname));
            b.Append(",\"username\":").Append(WatchV1ClientJson.Text(fence.Username));
            b.Append(",\"sessionId\":").Append(fence.SessionId.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"logonId\":").Append(fence.LogonId.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"identityGeneration\":").Append(fence.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"policyId\":").Append(WatchV1ClientJson.Text(tuple.PolicyId));
            b.Append(",\"effectiveRev\":").Append(tuple.EffectiveRev.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"effectiveHash\":").Append(WatchV1ClientJson.Text(tuple.EffectiveHash));
            b.Append(",\"clientWatchId\":").Append(WatchV1ClientJson.Text(clientWatchId));
            b.Append(",\"requestId\":").Append(WatchV1ClientJson.Text(requestId));
            b.Append(",\"requestSeq\":").Append(requestSeq.ToString(CultureInfo.InvariantCulture));
            b.Append('}');
            return Encoding.UTF8.GetBytes(b.ToString());
        }

        private void BeginOp(int opKind)
        {
            if (_inFlight != null || _transport == null || _fence == null) return;
            WatchV1TransportCall call = BuildCall(opKind);
            WatchV1Attempt attempt;
            try
            {
                attempt = _transport.Begin(call, OnTransportCompleted);
            }
            catch (Exception ex)
            {
                // a synchronous Begin failure (argument validation, wire creation):
                // shared backoff, never a crash and never a concurrent Begin
                RecordLocalFailure("begin-failed:" + ex.GetType().Name, ex is WebException);
                return;
            }
            _inFlight = new InFlightOp(attempt, call, opKind, _fence.Clone());
        }

        /// <summary>The single transport completion entry point.</summary>
        private void OnTransportCompleted(WatchV1AttemptCompletion completion)
        {
            lock (_gate)
            {
                if (_state == WatchV1SupervisorState.Stopped)
                {
                    // shutdown bookkeeping: local completion callbacks are invalidated
                    if (_inFlight != null && object.ReferenceEquals(_inFlight.Attempt, completion.Attempt))
                    {
                        _inFlight = null;
                        _abortedAtStop++;
                    }
                    else
                    {
                        _staleDrops++;
                    }
                    return;
                }
                InFlightOp op = _inFlight;
                if (op == null || !object.ReferenceEquals(op.Attempt, completion.Attempt))
                {
                    // a late/superseded callback: metric only, never any state change
                    _staleDrops++;
                    return;
                }
                _inFlight = null;
                if (!completion.IsCurrent
                    && completion.Kind != WatchV1CompletionKind.Timeout
                    && completion.Kind != WatchV1CompletionKind.Aborted)
                {
                    // Task 9 contract: Timeout/Aborted of the tracked attempt are
                    // handled terminals even with IsCurrent == false; every content
                    // kind with IsCurrent == false is a stale drop. A tracked content
                    // kind can never legitimately arrive not current; treat the
                    // impossible case as a bounded failure so the machine never stalls.
                    _staleDrops++;
                    RecordLocalFailure("tracked-not-current");
                    return;
                }
                HandleTerminal(op, completion);
            }
        }

        private void HandleTerminal(InFlightOp op, WatchV1AttemptCompletion completion)
        {
            switch (completion.Kind)
            {
                case WatchV1CompletionKind.Timeout:
                    // the transport's total-timeout timer terminal: shared backoff,
                    // next attempt - handled regardless of IsCurrent
                    RecordFailure(op, FailureNetwork, "timeout");
                    return;
                case WatchV1CompletionKind.Aborted:
                    // an explicit abort of the TRACKED attempt can only be ours (the
                    // pending flow untracks before aborting; Stop handled above)
                    RecordFailure(op, FailureAuth, "aborted");
                    return;
                case WatchV1CompletionKind.NetworkFailure:
                    RecordFailure(op, FailureNetwork, "network");
                    return;
                case WatchV1CompletionKind.Unsigned:
                    HandleUnsigned(op, completion);
                    return;
                case WatchV1CompletionKind.InvalidResponse:
                    RecordFailure(op, FailureInvalid, "invalid:" + completion.InvalidReason);
                    return;
                case WatchV1CompletionKind.ValidResponse:
                    HandleValid(op, completion);
                    return;
            }
        }

        private void HandleValid(InFlightOp op, WatchV1AttemptCompletion completion)
        {
            WatchV1ValidatedResponse response = completion.Response;
            if (response == null)
            {
                RecordFailure(op, FailureAuth, "valid-null");
                return;
            }
            // any signed, schema-valid response proves the server speaks v1: from
            // here on an unsigned 404/401 can never enter Legacy (spec 6.3/10.2)
            _v1TrustEstablished = true;
            if (response.Status == 200)
            {
                Handle200(op, response);
                return;
            }
            if (response.Status == 204)
            {
                Handle204(op, response);
                return;
            }
            HandleSignedError(op, response);
        }

        private void Handle200(InFlightOp op, WatchV1ValidatedResponse response)
        {
            // Task 12 (spec 9.2/7.1): the full-snapshot 200s (watch/rebind/full-policy) may carry
            // the optional negotiated heartbeatIntervalMs while the server switch is on - push
            // it to the attached reporter (the version 200 schema never carries it, so a version
            // response has HeartbeatIntervalMs == 0 and pushes nothing).
            PushHeartbeatIntervalLocked(response.HeartbeatIntervalMs);
            if (op.OpKind == OpVersion)
            {
                if (SameTuple(response.Tuple, op.Call.AppliedTuple))
                {
                    // healthy version poll: same tuple - health metrics only, the next
                    // poll waits uniform 2000..5000 ms
                    ResetFailureChains();
                    ScheduleNextOperation(HealthyVersionDelay());
                }
                else
                {
                    // a different tuple: immediately fetch the full snapshot through the
                    // SAME authenticated v1 full-policy endpoint (never traded for a
                    // Watch); re-entrant Begin from the completion callback is legal
                    ResetFailureChains();
                    BeginOp(OpFullPolicy);
                }
                return;
            }
            if (op.OpKind == OpFullPolicy)
            {
                if (WriteReadyFromResponse(op, response, "version-poll"))
                {
                    ResetFailureChains();
                    _lastEndpointIp = response.RemoteEndpointIp == null ? "" : response.RemoteEndpointIp;
                    _applied = CloneTuple(response.Tuple);
                    if (_state == WatchV1SupervisorState.IdentityPending)
                        _state = _degraded ? WatchV1SupervisorState.VersionFallback : WatchV1SupervisorState.Watching;
                    PushHeartbeatStateLocked();
                    ScheduleNextOperation(HealthyVersionDelay());
                }
                else
                {
                    RecordFailure(op, FailureInvalid, "ready-rejected");
                }
                return;
            }
            if (op.OpKind == OpRebind)
            {
                // Task 11: the approved rebind answers the FULL effective snapshot: ready written
                // with source=rebind, the endpoint change unlocks, the normal cycle resumes.
                if (WriteReadyFromResponse(op, response, "rebind"))
                {
                    ResetFailureChains();
                    _lastEndpointIp = response.RemoteEndpointIp == null ? _lastEndpointIp : response.RemoteEndpointIp;
                    _applied = CloneTuple(response.Tuple);
                    _pendingEndpointRebind = false;
                    if (_state == WatchV1SupervisorState.IdentityPending)
                        _state = _degraded ? WatchV1SupervisorState.VersionFallback : WatchV1SupervisorState.Watching;
                    PushHeartbeatStateLocked();
                    BeginOp(_degraded ? OpWatchProbe : OpWatch);
                }
                else
                {
                    RecordFailure(op, FailureInvalid, "rebind-ready-rejected");
                }
                return;
            }
            HandleWatch200(op, response);
        }

        private void HandleWatch200(InFlightOp op, WatchV1ValidatedResponse response)
        {
            // independent NGPOL1/SHA-256 verification: the validator recomputed the
            // hash from the flat; a 200 whose recomputed hash disagrees with the
            // signed tuple is never accepted (spec 7.1)
            if (!string.Equals(response.RecomputedEffectiveHash, response.Tuple.EffectiveHash, StringComparison.Ordinal))
            {
                RecordFailure(op, FailureInvalid, "hash-mismatch");
                return;
            }
            if (!WriteReadyFromResponse(op, response, "watch"))
            {
                RecordFailure(op, FailureInvalid, "ready-rejected");
                return;
            }
            ResetFailureChains();
            _lastEndpointIp = response.RemoteEndpointIp == null ? "" : response.RemoteEndpointIp;
            bool wasPending = _state == WatchV1SupervisorState.IdentityPending;
            if (op.OpKind == OpWatchProbe)
            {
                _probeValid++;
                if (_probeValid >= WatchRecoveryValidResponses)
                {
                    // three consecutive valid 200/204 watch responses exit the fallback
                    ExitFallback();
                }
            }
            _applied = CloneTuple(response.Tuple);
            if (_state != WatchV1SupervisorState.Revoked && _state != WatchV1SupervisorState.Legacy)
                _state = _degraded ? WatchV1SupervisorState.VersionFallback : WatchV1SupervisorState.Watching;
            PushHeartbeatStateLocked();
            if (wasPending)
                _log.Info("watch supervisor: identity converged ready");
            // a valid 200 writes the cache and immediately builds the next watch
            // (spec 8.1); in the recovery hold the next watch stays a probe
            BeginOp(_degraded ? OpWatchProbe : OpWatch);
        }

        private void Handle204(InFlightOp op, WatchV1ValidatedResponse response)
        {
            if (op.OpKind == OpRebind)
            {
                // Task 11: the rebind is a POST that answers 200 or a signed error - never a 204.
                RecordFailure(op, FailureInvalid, "rebind-204");
                return;
            }
            if (_state == WatchV1SupervisorState.IdentityPending)
            {
                // a 204 can never clear identity-pending (spec 7.2): protocol error
                RecordFailure(op, FailureInvalid, "pending-204");
                return;
            }
            ResetFailureChains();
            if (op.OpKind == OpWatch || op.OpKind == OpWatchProbe)
            {
                if (op.OpKind == OpWatchProbe)
                {
                    _probeValid++;
                    if (_probeValid >= WatchRecoveryValidResponses) ExitFallback();
                }
                // a valid 204 staggers the reconnect uniformly 200..1000 ms
                ScheduleNextOperation(StaggerDelay());
                return;
            }
            // a 204 on version/full: treat as the same-tuple healthy poll
            ScheduleNextOperation(HealthyVersionDelay());
        }

        private void HandleSignedError(InFlightOp op, WatchV1ValidatedResponse response)
        {
            string code = response.ErrorCode == null ? "" : response.ErrorCode;
            if (response.Status == 401 && string.Equals(code, "clock_skew", StringComparison.Ordinal))
            {
                // the transport already fed the signed time sample; retry with a fresh
                // nonce/requestId after the 1 s sample spacing, bounded by the failure
                // chain so a hostile clock_skew loop cannot spin
                RecordFailure(op, FailureAuth, "clock_skew", ClockSkewRetryMs);
                return;
            }
            if (string.Equals(code, "signature_invalid", StringComparison.Ordinal)
                || string.Equals(code, "nonce_replay", StringComparison.Ordinal)
                || string.Equals(code, "unknown_key", StringComparison.Ordinal))
            {
                OnCredentialFailure(code);
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "device_revoked", StringComparison.Ordinal))
            {
                EnterRevoked(op, response);
                return;
            }
            if (string.Equals(code, "identity_forbidden", StringComparison.Ordinal))
            {
                // cancel this identity's request semantics and re-read the local state;
                // a REAL identity change enters the pending flow inside ObserveIdentity
                ObserveIdentity();
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "stale_identity", StringComparison.Ordinal)
                || string.Equals(code, "identity_conflict", StringComparison.Ordinal))
            {
                // cancel this identity's request semantics and re-read the local state;
                // a REAL identity change enters the pending flow inside ObserveIdentity
                ObserveIdentity();
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "endpoint_forbidden", StringComparison.Ordinal))
            {
                if (op.OpKind == OpRebind)
                {
                    // Task 11 (spec 11.1): the one-time registration approval is missing, expired,
                    // consumed or does not cover the observed socket peer. Keep the pending
                    // SafeBaseline, mark NeedsProvisioning, and retry the rebind on the bounded
                    // backoff (>= 30 s while marked) - NEVER bypass back to the watch (不得绕过).
                    EngageNeedsProvisioning("rebind-approval");
                    if (!_rebindRefusalAlarmed)
                    {
                        _rebindRefusalAlarmed = true;
                        _log.Alarm("watch rebind refused: the one-time registration approval is missing or expired");
                    }
                    RecordFailure(op, FailureAuth, "rebind-refused");
                    return;
                }
                // The watch/version/full-policy path observed an endpoint change (Task 11: a
                // higher generation cannot expand the endpoint binding either): enter the
                // approval-gated rebind flow (local advance, SafeBaseline, then the rebind op).
                EnterPendingViaAdvance();
                return;
            }
            if (string.Equals(code, "endpoint_rebind_required", StringComparison.Ordinal))
            {
                // Task 11: the local advance retry rides the approval-gated rebind op.
                EnterPendingViaAdvance();
                return;
            }
            if (string.Equals(code, "watch_replaced", StringComparison.Ordinal)
                || string.Equals(code, "watch_owned", StringComparison.Ordinal)
                || string.Equals(code, "stale_request", StringComparison.Ordinal))
            {
                // single-instance arbitration is an operations issue: shared backoff,
                // never alternate 409s (spec 6.4)
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "too_large", StringComparison.Ordinal))
            {
                _log.Alarm("watch request rejected as too large; no automatic enlargement");
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "overloaded", StringComparison.Ordinal)
                || string.Equals(code, "replacement_rate", StringComparison.Ordinal))
            {
                // one 429 enters version fallback; honor the signed Retry-After with
                // 0..20% jitter, clamped to 60 s
                _consecFailures++;
                if (op.OpKind == OpWatchProbe) ResetProbeAfterFailure();
                EnterFallback();
                long delay = ApplyProvisioningFloor(RetryAfterDelay(response.RetryAfterMs));
                ScheduleNextOperation(delay);
                _log.Info("watch 429 " + code + "; honoring the signed Retry-After");
                return;
            }
            if (string.Equals(code, "unavailable", StringComparison.Ordinal)
                || string.Equals(code, "maintenance", StringComparison.Ordinal))
            {
                // maintenance/unavailable: enter the fallback and keep the trusted policy
                EnterFallback();
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "bad_request", StringComparison.Ordinal)
                || string.Equals(code, "timeout_out_of_range", StringComparison.Ordinal))
            {
                // a schema rejection needs a configuration repair: no tight retry; alarm once per episode
                if (_consecFailures >= 2 && !_configErrorAlarmRaised)
                {
                    _configErrorAlarmRaised = true;
                    _log.Alarm("watch rejected the request schema repeatedly; the configuration needs repair");
                }
                RecordFailure(op, FailureAuth, code);
                return;
            }
            if (string.Equals(code, "route_unavailable", StringComparison.Ordinal))
            {
                // a SIGNED 404 is a v1 server that cannot route: bounded failure, never Legacy
                RecordFailure(op, FailureAuth, code);
                return;
            }
            RecordFailure(op, FailureAuth, "signed-" + response.Status);
        }

        private void HandleUnsigned(InFlightOp op, WatchV1AttemptCompletion completion)
        {
            // an unsigned response is an UNTRUSTED network failure (spec 6.3): it can
            // never supply time, revision, identity or credential instructions and it
            // never writes the cache state
            if (completion.Status == 401)
            {
                // an unsigned unknown-key 401: still a credential failure - bounded
                // retry and a request for secure reprovisioning (spec 6.4)
                OnCredentialFailure("unknown_key_unsigned");
                RecordFailure(op, FailureAuth, "unsigned-401");
                return;
            }
            if (completion.Status == 404 && !_v1TrustEstablished && _config.AllowLegacyInitial)
            {
                // only the FIRST migration with allowLegacy may treat an unsigned 404
                // as an old server (spec 6.3/10.2); once v1 is verified, never again
                EnterLegacy();
                return;
            }
            RecordFailure(op, FailureAuth, "unsigned-" + completion.Status);
        }

        private void OnCredentialFailure(string reason)
        {
            _consecCredentialFailures++;
            WatchV1Credential fresh = TryReadCredentials();
            if (fresh != null && !SameCredential(fresh, _credential))
            {
                // rotated credentials: rebuild the transport over the new key; a fresh
                // clientWatchId rebinds through the server's owner rules
                try
                {
                    _transport = _transportFactory.Create(fresh);
                    _credential = fresh;
                    _consecCredentialFailures = 0;
                    if (_needsProvisioning)
                    {
                        _needsProvisioning = false;
                        _log.Info("watch credentials rotated; provisioning state cleared");
                    }
                    _log.Info("watch credential rotated after " + reason);
                }
                catch (Exception ex)
                {
                    _log.Info("watch transport rebuild failed: " + ex.GetType().Name);
                }
            }
            if (_consecCredentialFailures == CredentialFailureThreshold && !_needsProvisioning)
            {
                // spec 8.2.5: the tenth persistent credential failure marks
                // NeedsProvisioning and alarms ONCE; the ready cache keeps the last
                // trusted same-identity policy and pending keeps the SafeBaseline
                _needsProvisioning = true;
                _log.Alarm("watch credential failures persist; device marked needs-provisioning");
            }
        }

        private void EnterFallback()
        {
            if (_degraded) return;
            _degraded = true;
            _probeValid = 0;
            _nextProbeDueMs = _uptime.UptimeMs + Uniform(ProbeMinMs, ProbeMaxMs);
            if (_state == WatchV1SupervisorState.Watching) _state = WatchV1SupervisorState.VersionFallback;
            _log.Info("watch entered the bounded version fallback");
            PushHeartbeatStateLocked();
        }

        private void ExitFallback()
        {
            if (!_degraded) return;
            _degraded = false;
            _probeValid = 0;
            _nextProbeDueMs = -1;
            if (_state == WatchV1SupervisorState.VersionFallback) _state = WatchV1SupervisorState.Watching;
            _log.Info("watch recovered: three consecutive valid watch responses");
            PushHeartbeatStateLocked();
        }

        private void ResetProbeAfterFailure()
        {
            _probeValid = 0;
            _nextProbeDueMs = _uptime.UptimeMs + Uniform(ProbeMinMs, ProbeMaxMs);
        }

        private void EnterRevoked(InFlightOp op, WatchV1ValidatedResponse response)
        {
            EnterRevokedLocked(op.Identity,
                response.RemoteEndpointIp == null ? _lastEndpointIp : response.RemoteEndpointIp);
        }

        /// <summary>
        /// The revoked terminal (under the supervisor gate): the revoked SafeBaseline write, the
        /// bounded teardown, and the Task 11 heartbeat-reporter stand-down. A heartbeat-observed
        /// revocation races an in-flight policy request: it is untracked and aborted first (its
        /// late completion is a stale drop).
        /// </summary>
        private void EnterRevokedLocked(WatchV1Identity identity, string endpointIp)
        {
            if (_inFlight != null)
            {
                _inFlight = null;
                if (_transport != null)
                {
                    try { _transport.AbortCurrent(); } catch (Exception) { }
                }
            }
            try
            {
                WatchV1CacheWriteResult result = _cacheWriter.WriteRevoked(identity, endpointIp);
                if (result == WatchV1CacheWriteResult.Rejected)
                    _log.Alarm("watch revoked SafeBaseline write rejected by anti-rollback");
            }
            catch (Exception ex)
            {
                _log.Alarm("watch revoked SafeBaseline write failed: " + ex.GetType().Name);
            }
            ClearStyleSnapshotBestEffort("revoke");
            _lastEndpointIp = endpointIp;
            _degraded = false;
            _probeValid = 0;
            _nextProbeDueMs = -1;
            _due.Clear();
            Rearm();
            _state = WatchV1SupervisorState.Revoked;
            _log.Alarm("watch device revoked: policy requests stopped until secure reprovisioning");
            PushHeartbeatStateLocked();
        }

        private void EnterLegacy()
        {
            ClearStyleSnapshotBestEffort("legacy downgrade");
            if (_inFlight != null)
            {
                _inFlight = null;
                if (_transport != null)
                {
                    try { _transport.AbortCurrent(); } catch (Exception) { }
                }
            }
            _degraded = false;
            _probeValid = 0;
            _nextProbeDueMs = -1;
            _due.Clear();
            Rearm();
            _state = WatchV1SupervisorState.Legacy;
            _log.Info("watch v1 unavailable on an old server; supervisor entered legacy mode");
            PushHeartbeatStateLocked();
        }

        private bool WriteReadyFromResponse(InFlightOp op, WatchV1ValidatedResponse response, string source)
        {
            try
            {
                WatchV1CacheWriteResult result = _cacheWriter.WriteReady(
                    response.Tuple.PolicyId, response.Tuple.EffectiveRev, response.Tuple.EffectiveHash,
                    response.Kv, op.Identity, response.RemoteEndpointIp, source);
                if (result == WatchV1CacheWriteResult.Rejected)
                {
                    _log.Alarm("watch ready cache write rejected by the anti-rollback fence");
                    return false;
                }
                if (ServiceServerEndpoint.ApplyPolicyKv(response.Kv))
                    _config.UrlBase = ServiceServerEndpoint.CurrentUrlBase();
                if (result == WatchV1CacheWriteResult.Written)
                {
                    // The signed 200 + independently checked hash is the ONLY snapshot source.
                    // This best-effort layer can never turn an accepted wire write into a failure.
                    try
                    {
                        WatchV1StyleSnapshot.WriteVerifiedStyle(response.Kv, op.Identity.Username,
                            response.Tuple.EffectiveRev, response.Tuple.EffectiveHash,
                            response.Tuple.EffectiveRev, CurrentStyleEndpoint());
                    }
                    catch (Exception styleEx)
                    {
                        try { _log.Info("PolicyStyle write skipped after accepted ready wire: " + styleEx.GetType().Name); } catch { }
                    }
                }
                return true;   // Written, or Unchanged for a true duplicate (same tuple+identity)
            }
            catch (Exception ex)
            {
                _log.Alarm("watch ready cache write failed: " + ex.GetType().Name);
                return false;
            }
        }

        private string CurrentStyleEndpoint()
        {
            try
            {
                Uri current = new Uri(_config.UrlBase, UriKind.Absolute);
                return current.Host + ":" + current.Port.ToString(CultureInfo.InvariantCulture);
            }
            catch { return ""; }
        }

        private void ClearStyleSnapshotBestEffort(string reason)
        {
            try
            {
                WatchV1StyleSnapshot.ClearVerifiedStyle();
            }
            catch (Exception ex)
            {
                try { _log.Info("PolicyStyle clear skipped during " + reason + ": " + ex.GetType().Name); } catch { }
            }
        }

        // ---- failure bookkeeping and delays ----

        private void RecordFailure(InFlightOp op, int failureClass, string reason)
        {
            RecordFailure(op, failureClass, reason, -1);
        }

        private void RecordFailure(InFlightOp op, int failureClass, string reason, long delayOverride)
        {
            if (failureClass == FailureNetwork && ServiceServerEndpoint.TransportFailed())
            {
                _consecFailures = 0;
                _consecInvalid = 0;
                _config.UrlBase = ServiceServerEndpoint.CurrentUrlBase();
                ScheduleNextOperation(1);
                _log.Info("watch migrated endpoint failed; reverted to baked for an immediate retry");
                return;
            }
            _consecFailures++;
            if (failureClass == FailureInvalid) _consecInvalid++;
            if (op != null && op.OpKind == OpWatchProbe) ResetProbeAfterFailure();
            if (!_degraded
                && (_consecFailures >= FallbackFailureThreshold || _consecInvalid >= FallbackInvalidThreshold))
            {
                EnterFallback();
            }
            long delay = delayOverride >= 0 ? delayOverride : BackoffDelay(_consecFailures);
            ScheduleNextOperation(delay);
            _log.Info("watch attempt failed: " + reason + " (consecutive " + _consecFailures + ")");
        }

        /// <summary>A failure with no completed operation (a synchronous Begin failure).</summary>
        private void RecordLocalFailure(string reason)
        {
            RecordLocalFailure(reason, false);
        }

        private void RecordLocalFailure(string reason, bool genuineTransportFailure)
        {
            if (genuineTransportFailure && ServiceServerEndpoint.TransportFailed())
            {
                _consecFailures = 0;
                _consecInvalid = 0;
                _config.UrlBase = ServiceServerEndpoint.CurrentUrlBase();
                ScheduleNextOperation(1);
                _log.Info("watch migrated endpoint begin failed; reverted to baked for an immediate retry");
                return;
            }
            _consecFailures++;
            if (!_degraded
                && (_consecFailures >= FallbackFailureThreshold || _consecInvalid >= FallbackInvalidThreshold))
            {
                EnterFallback();
            }
            ScheduleNextOperation(ApplyProvisioningFloor(BackoffDelay(_consecFailures)));
            _log.Info("watch attempt failed: " + reason);
        }

        private void ResetFailureChains()
        {
            _consecFailures = 0;
            _consecInvalid = 0;
            _consecCredentialFailures = 0;
            _configErrorAlarmRaised = false;
            _rebindRefusalAlarmed = false;   // Task 11: a fresh refusal episode may alarm again
            if (_needsProvisioning && Engaged)
            {
                _needsProvisioning = false;
                _log.Info("watch recovered by a valid response; provisioning state cleared");
            }
        }

        private long ApplyProvisioningFloor(long delayMs)
        {
            // while NeedsProvisioning the automatic requests never exceed one per 30 s
            return _needsProvisioning && delayMs < ProvisioningPollMs ? ProvisioningPollMs : delayMs;
        }

        private long BackoffDelay(int step)
        {
            long basis = step <= 0 ? SharedBackoffMs[0]
                : step <= SharedBackoffMs.Length ? SharedBackoffMs[step - 1]
                : SharedBackoffMs[SharedBackoffMs.Length - 1];
            long delay = (long)Math.Round(basis * JitterFactor());
            if (delay > BackoffMaxMs) delay = BackoffMaxMs;
            if (delay < 1) delay = 1;
            return delay;
        }

        private double JitterFactor()
        {
            return 0.8 + (2.0 * BackoffJitter) * NextUnit();
        }

        private long RetryAfterDelay(long retryAfterMs)
        {
            if (retryAfterMs < 1000) return BackoffDelay(_consecFailures);   // malformed: the shared backoff
            long delay = (long)Math.Round(retryAfterMs * (1.0 + RetryAfterJitter * NextUnit()));
            if (delay > RetryAfterMaxMs) delay = RetryAfterMaxMs;
            if (delay < 1) delay = 1;
            return delay;
        }

        private long HealthyVersionDelay()
        {
            return Uniform(HealthyVersionMinMs, HealthyVersionMaxMs);
        }

        private long StaggerDelay()
        {
            return Uniform(StaggerMinMs, StaggerMaxMs);
        }

        private long Uniform(long minInclusive, long maxInclusive)
        {
            if (maxInclusive < minInclusive) maxInclusive = minInclusive;
            double unit = NextUnit();
            long value = minInclusive + (long)Math.Floor(unit * (double)(maxInclusive - minInclusive + 1));
            if (value > maxInclusive) value = maxInclusive;
            return value;
        }

        private double NextUnit()
        {
            try { return _random.NextUnit(); }
            catch (Exception) { return 0.5; }
        }

        private void ScheduleNextOperation(long delayMs)
        {
            if (delayMs < 1) delayMs = 1;
            delayMs = ApplyProvisioningFloor(delayMs);
            long due = _uptime.UptimeMs + delayMs;
            // never schedule the next poll past a DUE watch probe: the probe must be
            // able to preempt the version cycle without concurrent requests. While
            // NeedsProvisioning the 30 s floor owns every automatic request instead.
            if (!_needsProvisioning && _degraded && _probeValid == 0 && _nextProbeDueMs >= 0 && _nextProbeDueMs < due)
                due = _nextProbeDueMs;
            AddDue(DueNextOperation, due);
        }

        // ---- the due-action engine (one instance per action kind) ----

        private void AddDue(int kind, long dueAtMs)
        {
            for (int i = 0; i < _due.Count; i++)
            {
                if (_due[i].Kind == kind)
                {
                    _due[i].DueAtMs = dueAtMs;
                    Rearm();
                    return;
                }
            }
            _due.Add(new DueAction(kind, dueAtMs));
            Rearm();
        }

        private void Rearm()
        {
            if (_state == WatchV1SupervisorState.Stopped
                || _state == WatchV1SupervisorState.Legacy
                || _state == WatchV1SupervisorState.Revoked)
            {
                _scheduler.Disarm();
                return;
            }
            long earliest = -1;
            for (int i = 0; i < _due.Count; i++)
            {
                if (earliest < 0 || _due[i].DueAtMs < earliest) earliest = _due[i].DueAtMs;
            }
            if (earliest < 0)
            {
                _scheduler.Disarm();
                return;
            }
            long delay = earliest - _uptime.UptimeMs;
            if (delay < 1) delay = 1;
            _scheduler.Arm(delay);
        }

        private void OnScheduledFired()
        {
            lock (_gate) { RunDue(); }
        }

        private void RunDue()
        {
            // run every due action in due-time order; a RunAction only ever adds
            // FUTURE work, so this loop always terminates (no tight loop)
            while (true)
            {
                int index = -1;
                long earliest = long.MaxValue;
                for (int i = 0; i < _due.Count; i++)
                {
                    if (_due[i].DueAtMs <= _uptime.UptimeMs && _due[i].DueAtMs < earliest)
                    {
                        earliest = _due[i].DueAtMs;
                        index = i;
                    }
                }
                if (index < 0) break;
                int kind = _due[index].Kind;
                _due.RemoveAt(index);
                RunAction(kind);
            }
            Rearm();
        }

        private void RunAction(int kind)
        {
            switch (kind)
            {
                case DueNextOperation: RunNextPolicyOperation(); return;
                case DuePollCredentials: PollCredentials(); return;
                case DueUnresolvedAlertCheck: RunUnresolvedAlertCheck(); return;
                case DueRetryAdvance: EnterPendingViaAdvance(); return;
            }
        }

        // ---- small helpers ----

        private WatchV1CacheSnapshot ReadVerifiedCache()
        {
            try { return _cacheReader.ReadVerified(); }
            catch (Exception) { return null; }
        }

        private WatchV1Credential TryReadCredentials()
        {
            try { return _credentials.TryRead(); }
            catch (Exception) { return null; }
        }

        private static bool IsV1ReadySource(string source)
        {
            return string.Equals(source, "watch", StringComparison.Ordinal)
                || string.Equals(source, "version-poll", StringComparison.Ordinal)
                || string.Equals(source, "rebind", StringComparison.Ordinal);
        }

        /// <summary>
        /// Whether ONE VERIFIED signed cache proves the DEVICE has already established
        /// v1 (fix round 1: protocol trust is device-level, never identity-level).
        /// A ready watch/version-poll/rebind wire proves it, and so does an
        /// identity-pending or revoked SafeBaseline wire that PRESERVED a positive
        /// watch high-water: only a converged v1 200 ever raises the high-water, so a
        /// restart out of a legal pending state keeps the trust and an unsigned
        /// 404/401 can never enter Legacy (spec 10.2). A legacy mark (high-water 0 by
        /// the Task 8 wire rules), a pending wire that never converged (high-water 0)
        /// and a missing cache prove NOTHING - the first migration with
        /// allowLegacyInitial keeps its old-server exit. A provisioned identity
        /// record alone is never a trust proof either.
        /// </summary>
        private static bool CacheProvesV1Trust(WatchV1CacheSnapshot cache)
        {
            if (cache == null) return false;
            if (IsV1ReadySource(cache.Source)) return true;
            return cache.HighWaterRev > 0;
        }

        private static bool SameFenceGeneration(WatchV1Identity a, WatchV1Identity b)
        {
            if (a == null || b == null) return a == b;
            return a.IdentityGeneration == b.IdentityGeneration && a.SameFenceIdentity(b);
        }

        private static bool SameTuple(WatchV1Tuple a, WatchV1Tuple b)
        {
            if (a == null || b == null) return a == b;
            return a.EffectiveRev == b.EffectiveRev
                && string.Equals(a.PolicyId, b.PolicyId, StringComparison.Ordinal)
                && string.Equals(a.EffectiveHash, b.EffectiveHash, StringComparison.Ordinal);
        }

        private static bool SameCredential(WatchV1Credential a, WatchV1Credential b)
        {
            if (a == null || b == null) return a == b;
            if (!string.Equals(a.DeviceId, b.DeviceId, StringComparison.Ordinal)) return false;
            if (!string.Equals(a.KeyId, b.KeyId, StringComparison.Ordinal)) return false;
            if (a.Secret.Length != b.Secret.Length) return false;
            for (int i = 0; i < a.Secret.Length; i++)
            {
                if (a.Secret[i] != b.Secret[i]) return false;
            }
            return true;
        }

        private static WatchV1Tuple EmptyTuple()
        {
            WatchV1Tuple tuple = new WatchV1Tuple();
            tuple.PolicyId = "";
            tuple.EffectiveRev = 0;
            tuple.EffectiveHash = "";
            return tuple;
        }

        private static WatchV1Tuple CloneTuple(WatchV1Tuple tuple)
        {
            WatchV1Tuple copy = new WatchV1Tuple();
            if (tuple != null)
            {
                copy.PolicyId = tuple.PolicyId;
                copy.EffectiveRev = tuple.EffectiveRev;
                copy.EffectiveHash = tuple.EffectiveHash;
            }
            return copy;
        }

        private static WatchV1Tuple TupleFromSnapshot(WatchV1CacheSnapshot snapshot)
        {
            WatchV1Tuple tuple = new WatchV1Tuple();
            tuple.PolicyId = snapshot.PolicyId;
            tuple.EffectiveRev = snapshot.EffectiveRev;
            tuple.EffectiveHash = snapshot.EffectiveHash;
            return tuple;
        }
    }

    /// <summary>JSON string escaping shared by the Task 11 POST body builders (both classes).</summary>
    internal static class WatchV1ClientJson
    {
        internal static string Text(string value)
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
                        text.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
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
    /// Task 11 (spec 8.1): the explicit per-origin HTTP connection capacity for the .NET 3.5
    /// client transports. The .NET 3.5 default of TWO connections per host would serialize the
    /// long-polling Watch behind every independent heartbeat (and the later audit upload) -
    /// Watch + heartbeat + audit would queue and deadlock against the 2-connection limit.
    /// RaiseCapacity lifts ONE ServicePoint (the server origin) to minCapacity and NEVER lowers an
    /// existing higher limit; it is local and explicit (never ServicePointManager.DefaultConnectionLimit,
    /// never an unbounded thread pool). A failure is NEVER silent (fix round 1 Minor): it raises the
    /// alarm log hook naming the two-connection default that stays in effect, so the queueing risk
    /// is visible instead of silently reverting to 2 connections.
    /// </summary>
    internal static class WatchV1ConnectionPolicy
    {
        /// <summary>watch 1 + heartbeat 1 + audit 1 + one spare for overlap during rotation.</summary>
        public const int DefaultCapacity = 4;

        internal static void RaiseCapacity(string urlBase, int minCapacity, IWatchV1SupervisorLog log)
        {
            if (minCapacity <= 0) return;
            try
            {
                Uri uri = new Uri(urlBase);
                ServicePoint point = ServicePointManager.FindServicePoint(uri);
                if (point != null)
                {
                    if (point.ConnectionLimit < minCapacity)
                    {
                        point.ConnectionLimit = minCapacity;
                        if (log != null)
                        {
                            log.Info("watch connection capacity raised to "
                                + minCapacity.ToString(CultureInfo.InvariantCulture)
                                + " for the server origin");
                        }
                    }
                    return;
                }
                if (log != null)
                {
                    log.Alarm("watch connection capacity unavailable for the server origin; the .NET 3.5 two-connection-per-host default stays in effect");
                }
            }
            catch (Exception ex)
            {
                if (log != null)
                {
                    log.Alarm("watch connection capacity raise failed (" + ex.GetType().Name
                        + "); the .NET 3.5 two-connection-per-host default stays in effect");
                }
            }
        }
    }

    /// <summary>
    /// The Service Watch v1 heartbeat reporter (spec 9.1/9.2): ONE authenticated heartbeat per
    /// device on its OWN transport instance and its OWN single in-flight beat (never shared with
    /// the Watch), reporting the VERIFIED local cache state - the applied tuple, cacheSeq,
    /// identityState, policyProtocol, capabilities and the client's ACTUALLY adopted base
    /// interval. The supervisor pushes its state transitions (OnSupervisorState); the first beat
    /// goes out within 2 s of the supervisor engaging (组件 ready). While heartbeatV1Enabled stays
    /// off (Task 12's gate) the base period is the legacy uniform 4500..6000 ms draw per round;
    /// heartbeat failures back off independently (1, 2, 4, 8, 16, 30, 30... s with +-20% jitter)
    /// and never disturb the policy path.
    ///
    /// Locking: the supervisor calls OnSupervisorState UNDER its own gate - the hook only takes
    /// the reporter gate, stores the state and arms the scheduler, and NEVER calls back into the
    /// supervisor (no lock cycle can form). The beat reads the supervisor-pushed state and the
    /// cache OUTSIDE the reporter gate; OnHeartbeatRevoked is called from the completion path with
    /// NO reporter gate held.
    ///
    /// DORMANT by default: nothing constructs or attaches it until the Task 13 full-bundle gate
    /// wires it next to the supervisor (real provisioning is Task 14).
    /// Compiled into WatermarkService.exe and the Watch v1 client test exe only (.NET 3.5 / C# 3).
    /// </summary>
    public sealed class WatchV1HeartbeatReporter
    {
        /// <summary>Spec 9.2/10.2: the legacy base period while heartbeatV1Enabled stays off.</summary>
        public const long LegacyIntervalMinMs = 4500;
        public const long LegacyIntervalMaxMs = 6000;

        /// <summary>Spec 9.2: the startup beat goes out within 2 s of the component becoming ready.</summary>
        public const long StartupWindowMinMs = 200;
        public const long StartupWindowMaxMs = 2000;

        public const string HeartbeatPath = "/api/clients/heartbeat";
        public const string CapabilityPolicyWatchV1 = "policyWatchV1";

        /// <summary>The independent failure backoff (spec 9.2: 故障退避独立计算).</summary>
        public static readonly long[] BackoffStepsMs = new long[] { 1000, 2000, 4000, 8000, 16000, 30000 };
        public const long BackoffMaxMs = 30000;
        public const double BackoffJitter = 0.2;
        public const long RetryAfterMaxMs = 60000;
        public const double RetryAfterJitter = 0.2;
        public const long ClockSkewRetryMs = 1000;
        public const long MidTransitionRetryMs = 1000;

        private const string ProtocolWatchV1 = "watch-v1";
        private const string ProtocolLegacy = "legacy";

        private readonly WatchV1Supervisor _supervisor;
        private readonly string _urlBase;
        internal Func<string> UrlBaseOverride = null;
        private readonly IWatchV1TransportFactory _transportFactory;
        private readonly IWatchV1CredentialProvider _credentials;
        private readonly WatchV1CacheReader _cacheReader;
        private readonly IWatchV1UptimeClock _uptime;
        private readonly IWatchV1RandomSource _random;
        private readonly IWatchV1SupervisorLog _log;
        private readonly IWatchV1Scheduler _scheduler;
        private readonly object _gate = new object();

        private bool _started;                        // armed by an engaged push
        private bool _stopped;                        // terminal: Revoked/Legacy/Stopped/first revocation
        private bool _beatInFlight;
        private WatchV1Identity _fence;               // the last pushed supervisor fence
        private bool _engaged;
        private WatchV1SupervisorState _supervisorState;
        private long _intervalBaseMs;                 // the currently adopted base period
        private bool _intervalNegotiated;             // Task 12 (spec 9.2): a valid interval was adopted
        private int _consecFailures;
        private long _protocolErrors;                 // Task 12: invalid responses seen by the beat channel
        private WatchV1Credential _credential;
        private IWatchV1Transport _transport;
        private long _beatsStarted;
        private long _staleCompletions;

        public WatchV1HeartbeatReporter(WatchV1Supervisor supervisor, string urlBase,
            IWatchV1TransportFactory transportFactory, IWatchV1CredentialProvider credentialProvider,
            WatchV1CacheReader cacheReader, IWatchV1UptimeClock uptime, IWatchV1RandomSource random,
            IWatchV1SchedulerFactory schedulerFactory, IWatchV1SupervisorLog log)
        {
            if (supervisor == null) throw new ArgumentNullException("supervisor");
            if (string.IsNullOrEmpty(urlBase)) throw new ArgumentException("urlBase is required", "urlBase");
            if (!urlBase.StartsWith("http://", StringComparison.Ordinal)
                && !urlBase.StartsWith("https://", StringComparison.Ordinal))
                throw new ArgumentException("urlBase must be an absolute http(s) URL", "urlBase");
            if (transportFactory == null) throw new ArgumentNullException("transportFactory");
            if (credentialProvider == null) throw new ArgumentNullException("credentialProvider");
            if (cacheReader == null) throw new ArgumentNullException("cacheReader");
            if (uptime == null) throw new ArgumentNullException("uptime");
            if (random == null) throw new ArgumentNullException("random");
            if (schedulerFactory == null) throw new ArgumentNullException("schedulerFactory");
            if (log == null) throw new ArgumentNullException("log");
            _supervisor = supervisor;
            _urlBase = urlBase;
            _transportFactory = transportFactory;
            _credentials = credentialProvider;
            _cacheReader = cacheReader;
            _uptime = uptime;
            _random = random;
            _log = log;
            _scheduler = schedulerFactory.Create(OnScheduledFired);
        }

        /// <summary>True while the reporter runs (started by an engage push, not stopped).</summary>
        public bool Running { get { lock (_gate) { return _started && !_stopped; } } }

        /// <summary>True after the terminal stand-down (Revoked/Legacy/Stopped/first revocation).</summary>
        public bool Stopped { get { lock (_gate) { return _stopped; } } }

        /// <summary>The last pushed supervisor engagement flag (diagnostics).</summary>
        public bool SupervisorEngaged { get { lock (_gate) { return _engaged; } } }

        /// <summary>The last pushed supervisor state (diagnostics).</summary>
        public WatchV1SupervisorState SupervisorState { get { lock (_gate) { return _supervisorState; } } }

        /// <summary>The client's currently adopted base interval (the value the next beat reports).</summary>
        public long ReportedIntervalMs { get { lock (_gate) { return _intervalBaseMs; } } }

        /// <summary>
        /// Task 12 (spec 9.2): true once a VALID signed heartbeatIntervalMs has been adopted (from
        /// the heartbeat ack or a full-snapshot 200). While false the rounds keep the legacy
        /// U[4500, 6000] ms draw; once true a MISSING field retains the last valid base (不回 legacy).
        /// </summary>
        public bool IntervalNegotiated { get { lock (_gate) { return _intervalNegotiated; } } }

        /// <summary>
        /// Task 12 (spec 9.2): invalid beat responses seen since the reporter armed - an illegal
        /// heartbeatIntervalMs type or a non-positive value invalidates the whole response, so
        /// the count IS the recorded protocol error for the negotiation field (low-cardinality).
        /// </summary>
        public long ProtocolErrors { get { lock (_gate) { return _protocolErrors; } } }

        /// <summary>The independent failure chain since the last valid response.</summary>
        public int ConsecutiveFailures { get { lock (_gate) { return _consecFailures; } } }

        /// <summary>Beats started since the reporter armed (low-cardinality health metric).</summary>
        public long BeatsStarted { get { lock (_gate) { return _beatsStarted; } } }

        /// <summary>Late/superseded beat completions (low-cardinality health metric).</summary>
        public long StaleCompletions { get { lock (_gate) { return _staleCompletions; } } }

        /// <summary>
        /// The supervisor push (UNDER the supervisor gate): store the state and arm the startup
        /// beat on the first ENGAGED push. A standing-down push (Revoked/Legacy/Stopped) stops the
        /// reporter permanently - reprovisioning rebuilds the supervisor AND the reporter together.
        /// Never calls back into the supervisor.
        /// </summary>
        public void OnSupervisorState(WatchV1Identity fence, bool engaged, WatchV1SupervisorState state)
        {
            lock (_gate)
            {
                if (_stopped) return;
                _fence = fence;
                _engaged = engaged;
                _supervisorState = state;
                if (!engaged)
                {
                    StopLocked();
                    return;
                }
                if (_started) return;
                _started = true;
                _consecFailures = 0;
                // Task 12 (spec 9.2): a Watch 200 may have negotiated the interval BEFORE the
                // engage push armed the startup beat - the negotiated base is sticky and the
                // startup beat reports it; only a never-negotiated reporter draws legacy.
                if (!_intervalNegotiated)
                {
                    _intervalBaseMs = Uniform(LegacyIntervalMinMs, LegacyIntervalMaxMs);
                }
                _scheduler.Arm(Uniform(StartupWindowMinMs, StartupWindowMaxMs));
            }
        }

        /// <summary>
        /// Task 12 (spec 9.2): adopt a negotiated base interval. The value arrives signed (the
        /// heartbeat ack 200 or a full-snapshot 200), so an out-of-range VALUE is trusted after
        /// clamping to the 15000..120000 protocol boundary (the clamp is recorded as a signed
        /// configuration correction); a non-positive value never reaches here (the validator
        /// rejects it - a protocol error that keeps the last valid base). The base becomes the
        /// value the next beat reports and the anchor of every round's I * U[0.9, 1.1] draw.
        /// Called by the supervisor's 200 push hook UNDER the supervisor gate: this hook only
        /// takes its own gate and never calls back (no lock cycle can form). A STOPPED reporter
        /// ignores it (terminal).
        /// </summary>
        public void OnNegotiatedIntervalMs(long intervalMs)
        {
            lock (_gate)
            {
                if (_stopped) return;
                long clamped = WatchV1HeartbeatNegotiation.ClampIntervalMs(intervalMs);
                if (clamped != intervalMs)
                {
                    _log.Info("watch heartbeat interval clamped to " + clamped.ToString(CultureInfo.InvariantCulture)
                        + " ms (signed value " + intervalMs.ToString(CultureInfo.InvariantCulture) + " ms)");
                }
                _intervalBaseMs = clamped;
                _intervalNegotiated = true;
            }
        }

        /// <summary>Stop: disarm and abort the in-flight beat. Idempotent; a stopped reporter never restarts.</summary>
        public void Stop()
        {
            IWatchV1Transport transport;
            lock (_gate)
            {
                transport = _transport;
                StopLocked();
            }
            if (transport != null)
            {
                try { transport.AbortCurrent(); } catch (Exception) { }
            }
        }

        private void StopLocked()
        {
            _stopped = true;
            _started = false;
            _scheduler.Disarm();
        }

        private void OnScheduledFired()
        {
            lock (_gate)
            {
                if (_stopped || !_started || _beatInFlight) return;
            }
            RunBeat();
        }

        // ---- the beat ----

        private void RunBeat()
        {
            WatchV1Identity fence;
            lock (_gate) { fence = _fence; }
            if (fence == null)
            {
                ScheduleFailureBackoff(-1);
                return;
            }
            WatchV1Credential credential = TryReadCredentials();
            if (credential == null)
            {
                // Not provisioned: the supervisor owns the NeedsProvisioning mark; back off here.
                ScheduleFailureBackoff(-1);
                return;
            }
            WatchV1CacheSnapshot cache;
            try { cache = _cacheReader.ReadVerified(); }
            catch (Exception) { cache = null; }
            if (cache == null || cache.IdentityGeneration != fence.IdentityGeneration)
            {
                // No verified cache for the pushed fence (a mid-transition window between the fence
                // advance and the SafeBaseline write): retry shortly, never a fabricated report.
                ScheduleRetry(MidTransitionRetryMs);
                return;
            }
            IWatchV1Transport transport = TransportFor(credential);
            if (transport == null)
            {
                ScheduleFailureBackoff(-1);
                return;
            }
            WatchV1TransportCall call = BuildHeartbeatCall(fence, cache);
            lock (_gate)
            {
                if (_stopped || !_started || _beatInFlight) return;
                _beatInFlight = true;
                _beatsStarted++;
            }
            try
            {
                transport.Begin(call, OnBeatCompleted);
            }
            catch (Exception ex)
            {
                // A synchronous Begin failure (argument validation): the bounded failure path.
                lock (_gate) { _beatInFlight = false; }
                _log.Info("watch heartbeat begin failed: " + ex.GetType().Name);
                if (ex is WebException) ScheduleTransportFailureBackoff(-1);
                else ScheduleFailureBackoff(-1);
            }
        }

        private WatchV1TransportCall BuildHeartbeatCall(WatchV1Identity fence, WatchV1CacheSnapshot cache)
        {
            bool ready = cache.State == WatchV1CacheState.Ready;
            // A legacy-marked ready cache carries the EMPTY v1 tuple by the frozen Task 8 wire rules:
            // the legacy pair never enters the v1 report (禁止混用).
            string policyId = ready ? cache.PolicyId : "";
            long appliedRev = ready ? cache.EffectiveRev : 0;
            string appliedHash = ready ? cache.EffectiveHash : "";
            string policyProtocol = ready && string.Equals(cache.Source, ProtocolLegacy, StringComparison.Ordinal)
                ? ProtocolLegacy : ProtocolWatchV1;
            string identityState = IdentityStateText(cache.State);
            long intervalMs;
            lock (_gate) { intervalMs = _intervalBaseMs; }
            WatchV1TransportCall call = new WatchV1TransportCall();
            call.Method = "POST";
            call.Path = HeartbeatPath;
            call.UrlBase = UrlBaseOverride == null ? _urlBase : UrlBaseOverride();
            call.DeviceId = fence.DeviceId;
            call.Hostname = fence.Hostname;
            call.Username = fence.Username;
            call.SessionId = fence.SessionId;
            call.LogonId = fence.LogonId;
            call.IdentityGeneration = fence.IdentityGeneration;
            call.AppliedTuple = new WatchV1Tuple();
            call.AppliedTuple.PolicyId = policyId;
            call.AppliedTuple.EffectiveRev = appliedRev;
            call.AppliedTuple.EffectiveHash = appliedHash;
            call.TimeoutMs = 0;
            // Fix round 1 (C1/spec 6.1): the POST body is built AFTER the attempt ids are
            // allocated - ALL common fields, including the correlation triple, live in the JSON
            // top level and the URL is ONLY the base+path.
            call.BodyFactory = delegate(WatchV1Attempt attempt)
            {
                return BuildHeartbeatBody(fence, cache, policyId, appliedRev, appliedHash,
                    policyProtocol, identityState, intervalMs,
                    attempt.ClientWatchId, attempt.Id, attempt.RequestSeq);
            };
            return call;
        }

        /// <summary>
        /// The heartbeat POST body (spec 9.1, fix round 1 C1): ALL common fields - including the
        /// attempt-derived correlation triple - in the JSON top level; the report fields
        /// materialize the canonical tuple from policyId/appliedRev/appliedHash.
        /// </summary>
        private static byte[] BuildHeartbeatBody(WatchV1Identity fence, WatchV1CacheSnapshot cache,
            string policyId, long appliedRev, string appliedHash, string policyProtocol,
            string identityState, long intervalMs, string clientWatchId, string requestId, long requestSeq)
        {
            StringBuilder b = new StringBuilder(576);
            b.Append("{\"watchVersion\":1");
            b.Append(",\"deviceId\":").Append(WatchV1ClientJson.Text(fence.DeviceId));
            b.Append(",\"hostname\":").Append(WatchV1ClientJson.Text(fence.Hostname));
            b.Append(",\"username\":").Append(WatchV1ClientJson.Text(fence.Username));
            b.Append(",\"sessionId\":").Append(fence.SessionId.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"logonId\":").Append(fence.LogonId.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"identityGeneration\":").Append(fence.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"policyId\":").Append(WatchV1ClientJson.Text(policyId));
            b.Append(",\"appliedRev\":").Append(appliedRev.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"appliedHash\":").Append(WatchV1ClientJson.Text(appliedHash));
            b.Append(",\"policyProtocol\":").Append(WatchV1ClientJson.Text(policyProtocol));
            b.Append(",\"cacheSeq\":").Append(cache.CacheSeq.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"identityState\":").Append(WatchV1ClientJson.Text(identityState));
            b.Append(",\"identityHash\":").Append(WatchV1ClientJson.Text(cache.IdentityHash));
            b.Append(",\"agentCapabilities\":").Append(WatchV1ClientJson.Text(CapabilityPolicyWatchV1));
            b.Append(",\"heartbeatIntervalMs\":").Append(intervalMs.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"clientWatchId\":").Append(WatchV1ClientJson.Text(clientWatchId));
            b.Append(",\"requestId\":").Append(WatchV1ClientJson.Text(requestId));
            b.Append(",\"requestSeq\":").Append(requestSeq.ToString(CultureInfo.InvariantCulture));
            b.Append('}');
            return Encoding.UTF8.GetBytes(b.ToString());
        }

        private static string IdentityStateText(WatchV1CacheState state)
        {
            switch (state)
            {
                case WatchV1CacheState.Ready: return "ready";
                case WatchV1CacheState.IdentityPending: return "identity-pending";
                default: return "revoked";
            }
        }

        private void OnBeatCompleted(WatchV1AttemptCompletion completion)
        {
            lock (_gate)
            {
                _beatInFlight = false;
                if (_stopped) return;
            }
            // Everything below runs with NO reporter gate held (the revocation notification takes
            // the supervisor gate).
            if (!completion.IsCurrent
                && completion.Kind != WatchV1CompletionKind.Timeout
                && completion.Kind != WatchV1CompletionKind.Aborted)
            {
                lock (_gate) { _staleCompletions++; }
                ScheduleFailureBackoff(-1);
                return;
            }
            switch (completion.Kind)
            {
                case WatchV1CompletionKind.Timeout:
                case WatchV1CompletionKind.NetworkFailure:
                    ScheduleTransportFailureBackoff(-1);
                    return;
                case WatchV1CompletionKind.Aborted:
                    // Only our own Stop (handled above) or a defensive abort: stay bounded.
                    ScheduleFailureBackoff(-1);
                    return;
                case WatchV1CompletionKind.Unsigned:
                    HandleUnsigned(completion);
                    return;
                case WatchV1CompletionKind.InvalidResponse:
                    // Task 12 (spec 9.2): the invalid beat response IS the recorded protocol
                    // error (an illegal heartbeatIntervalMs type or a non-positive value
                    // invalidates the whole response; the adopted base stays at the last
                    // valid value - 记协议错误).
                    lock (_gate) { _protocolErrors++; }
                    _log.Info("watch heartbeat protocol error: "
                        + (completion.InvalidReason == null ? "<null>" : completion.InvalidReason));
                    ScheduleFailureBackoff(-1);
                    return;
                case WatchV1CompletionKind.ValidResponse:
                    HandleValid(completion);
                    return;
            }
        }

        private void HandleValid(WatchV1AttemptCompletion completion)
        {
            WatchV1ValidatedResponse response = completion.Response;
            if (response == null)
            {
                ScheduleFailureBackoff(-1);
                return;
            }
            string code = response.ErrorCode == null ? "" : response.ErrorCode;
            if (response.Status == 200)
            {
                // Task 12 (spec 9.2): the heartbeatV1Enabled ack - the metadata-only signed 200
                // validated by the dedicated heartbeat-path schema. A present heartbeatIntervalMs
                // is adopted (clamped + recorded); a MISSING field retains the last valid base -
                // once negotiated the reporter NEVER returns to the legacy draw (不回 legacy).
                if (response.HeartbeatIntervalMs > 0)
                {
                    OnNegotiatedIntervalMs(response.HeartbeatIntervalMs);
                }
                ScheduleSuccessRound();
                return;
            }
            if (response.Status == 204)
            {
                // The disabled-switch ack: draw the next legacy base and arm the next round. The
                // response tuple (the server's current) is diagnostics only - never a policy fetch
                // trigger. (A negotiated base survives the disabled switch: a full bundle never
                // sees the 204 while its server has the switch on, but a rolled-back server
                // keeps the last adopted base rather than re-entering the legacy draw.)
                ScheduleSuccessRound();
                return;
            }
            if (response.Status == 403 && string.Equals(code, "device_revoked", StringComparison.Ordinal))
            {
                // A valid device_revoked seen by the independent heartbeat: stop the reporter and
                // stop the supervisor's policy requests IMMEDIATELY (the Watch may be long-polling
                // for another 28 s). Called with NO reporter gate held.
                lock (_gate) { StopLocked(); }
                _log.Alarm("watch heartbeat observed device_revoked; reporter stopped");
                _supervisor.OnHeartbeatRevoked(response.RemoteEndpointIp);
                return;
            }
            if (response.Status == 401 && string.Equals(code, "clock_skew", StringComparison.Ordinal))
            {
                // The transport already fed the signed time sample: the 1 s sample spacing.
                ScheduleRetry(ClockSkewRetryMs);
                return;
            }
            if (string.Equals(code, "signature_invalid", StringComparison.Ordinal)
                || string.Equals(code, "nonce_replay", StringComparison.Ordinal)
                || string.Equals(code, "unknown_key", StringComparison.Ordinal))
            {
                OnCredentialFailure();
                ScheduleFailureBackoff(-1);
                return;
            }
            if (response.Status == 429
                && (string.Equals(code, "overloaded", StringComparison.Ordinal)
                    || string.Equals(code, "replacement_rate", StringComparison.Ordinal)))
            {
                ScheduleRetryAfter(response.RetryAfterMs);
                return;
            }
            // Every other signed error: the independent backoff (never the policy path's state).
            ScheduleFailureBackoff(-1);
        }

        private void HandleUnsigned(WatchV1AttemptCompletion completion)
        {
            if (completion.Status == 401)
            {
                // An unsigned unknown-key 401: a credential failure - rotation check + backoff.
                OnCredentialFailure();
                ScheduleFailureBackoff(-1);
                return;
            }
            ScheduleFailureBackoff(-1);
        }

        private void OnCredentialFailure()
        {
            WatchV1Credential fresh = TryReadCredentials();
            lock (_gate)
            {
                if (fresh != null && !SameCredential(fresh, _credential))
                {
                    // Rotated credentials: the next round rebuilds its own transport over the new key.
                    _transport = null;
                    _credential = null;
                    _consecFailures = 0;
                    _log.Info("watch heartbeat credentials rotated");
                }
            }
        }

        private IWatchV1Transport TransportFor(WatchV1Credential credential)
        {
            lock (_gate)
            {
                if (_transport != null && SameCredential(credential, _credential)) return _transport;
            }
            try
            {
                IWatchV1Transport transport = _transportFactory.Create(credential);
                lock (_gate)
                {
                    _transport = transport;
                    _credential = credential;
                }
                return transport;
            }
            catch (Exception ex)
            {
                _log.Info("watch heartbeat transport creation failed: " + ex.GetType().Name);
                return null;
            }
        }

        private WatchV1Credential TryReadCredentials()
        {
            try { return _credentials.TryRead(); }
            catch (Exception) { return null; }
        }

        // ---- scheduling (every delay from the injectable random source) ----

        private void ScheduleSuccessRound()
        {
            lock (_gate)
            {
                if (_stopped || !_started) return;
                _consecFailures = 0;
                long delay;
                if (_intervalNegotiated)
                {
                    // Task 12 (spec 9.2): every round is drawn independently at
                    // I * U[0.9, 1.1] around the negotiated base (default 54..66 s).
                    delay = NegotiatedRoundDelay(_intervalBaseMs);
                }
                else
                {
                    // heartbeatV1Enabled off / never negotiated: the legacy 4500..6000 ms draw.
                    _intervalBaseMs = Uniform(LegacyIntervalMinMs, LegacyIntervalMaxMs);
                    delay = _intervalBaseMs;
                }
                _scheduler.Arm(delay);
            }
        }

        /// <summary>Task 12 (spec 9.2): the independent per-round draw I * U[0.9, 1.1].</summary>
        private long NegotiatedRoundDelay(long baseIntervalMs)
        {
            long delay = (long)Math.Round(baseIntervalMs
                * (1.0 - WatchV1HeartbeatNegotiation.RoundJitter
                    + (2.0 * WatchV1HeartbeatNegotiation.RoundJitter) * NextUnit()));
            if (delay < 1) delay = 1;
            return delay;
        }

        private void ScheduleRetry(long fixedDelayMs)
        {
            lock (_gate)
            {
                if (_stopped || !_started) return;
                _scheduler.Arm(fixedDelayMs < 1 ? 1 : fixedDelayMs);
            }
        }

        private void ScheduleRetryAfter(long retryAfterMs)
        {
            long delay;
            if (retryAfterMs < 1000)
            {
                delay = BackoffDelay(_consecFailures + 1);
            }
            else
            {
                delay = (long)Math.Round(retryAfterMs * (1.0 + RetryAfterJitter * NextUnit()));
                if (delay > RetryAfterMaxMs) delay = RetryAfterMaxMs;
                if (delay < 1) delay = 1;
            }
            lock (_gate)
            {
                if (_stopped || !_started) return;
                _consecFailures++;
                _scheduler.Arm(delay);
            }
        }

        private void ScheduleFailureBackoff(long fixedDelayMs)
        {
            lock (_gate)
            {
                if (_stopped || !_started) return;
                _consecFailures++;
                long delay = fixedDelayMs >= 0 ? fixedDelayMs : BackoffDelay(_consecFailures);
                _scheduler.Arm(delay);
            }
        }

        // ONLY a genuine timeout/connection-level failure may clear a migration. Protocol,
        // signature, credential, stale-completion and defensive-abort paths stay on the endpoint.
        private void ScheduleTransportFailureBackoff(long fixedDelayMs)
        {
            if (ServiceServerEndpoint.TransportFailed())
            {
                lock (_gate)
                {
                    if (_stopped || !_started) return;
                    _consecFailures = 0;
                    _scheduler.Arm(1);
                }
                _log.Info("watch heartbeat transport failed; reverted to baked for an immediate retry");
                return;
            }
            ScheduleFailureBackoff(fixedDelayMs);
        }

        private long BackoffDelay(int step)
        {
            long basis = step <= 0 ? BackoffStepsMs[0]
                : step <= BackoffStepsMs.Length ? BackoffStepsMs[step - 1]
                : BackoffStepsMs[BackoffStepsMs.Length - 1];
            long delay = (long)Math.Round(basis * (0.8 + (2.0 * BackoffJitter) * NextUnit()));
            if (delay > BackoffMaxMs) delay = BackoffMaxMs;
            if (delay < 1) delay = 1;
            return delay;
        }

        private long Uniform(long minInclusive, long maxInclusive)
        {
            if (maxInclusive < minInclusive) maxInclusive = minInclusive;
            double unit = NextUnit();
            long value = minInclusive + (long)Math.Floor(unit * (double)(maxInclusive - minInclusive + 1));
            if (value > maxInclusive) value = maxInclusive;
            return value;
        }

        private double NextUnit()
        {
            try { return _random.NextUnit(); }
            catch (Exception) { return 0.5; }
        }

        private static bool SameCredential(WatchV1Credential a, WatchV1Credential b)
        {
            if (a == null || b == null) return a == b;
            if (!string.Equals(a.DeviceId, b.DeviceId, StringComparison.Ordinal)) return false;
            if (!string.Equals(a.KeyId, b.KeyId, StringComparison.Ordinal)) return false;
            if (a.Secret.Length != b.Secret.Length) return false;
            for (int i = 0; i < a.Secret.Length; i++)
            {
                if (a.Secret[i] != b.Secret[i]) return false;
            }
            return true;
        }
    }
}
