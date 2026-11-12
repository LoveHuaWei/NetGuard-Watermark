// ============================================================================
// NetGuard Watch v1 identity resolution and persistence for the SYSTEM service
// (WatermarkService.WatchV1.cs) - Task 7 of the realtime policy watch plan.
//
//   WatchV1ConsoleIdentitySource   resolves the REAL active console identity:
//                                  the active session comes from the existing
//                                  WTS helper (WTSEnumerateSessions prefers the
//                                  active console session, then any WTSActive
//                                  session such as RDP; none active means no
//                                  active user). The username comes from
//                                  WTSQuerySessionInformation(WTSUserName) and
//                                  the logonId from GetTokenInformation on the
//                                  user token returned by WTSQueryUserToken
//                                  (TOKEN_STATISTICS.AuthenticationId), so
//                                  sessionId reuse by a new logon is detected
//                                  and SYSTEM never impersonates the user
//                                  through WindowsIdentity.GetCurrent(). Any
//                                  resolution failure reads as the fixed
//                                  no-active-user identity: empty username,
//                                  sessionId 0, logonId 0.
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
//                                  (deviceId/keyId/>= 256-bit hex secret).
//                                  Missing, partial, or malformed values read as
//                                  not provisioned (NeedsProvisioning). This
//                                  provider NEVER creates or writes a default
//                                  device secret; real provisioning is Task 14.
//
// Compiled only into WatermarkService.exe together with WatermarkService.cs
// (.NET 3.5 / C# 3: no Task/async/await, no System.Text.Json, no HttpClient,
// no RegistryView, no post-3.5 APIs). The real WTS token path and the HKLM ACL
// behaviour are verified live on the target machines in Task 15; the Task 7
// tests cover the fencing semantics with controlled fake sources.
// ============================================================================

using System;
using System.Runtime.InteropServices;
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
            int sessionId;
            long logonId;
            string username;
            try
            {
                if (!TryResolve(out sessionId, out logonId, out username))
                    return identity;   // no active user: empty username, sessionId 0, logonId 0
            }
            catch
            {
                return identity;   // any resolution failure reads as no active user
            }
            identity.Username = username;
            identity.SessionId = sessionId;
            identity.LogonId = logonId;
            return identity;
        }

        private bool TryResolve(out int sessionId, out long logonId, out string username)
        {
            sessionId = -1;
            logonId = 0;
            username = "";
            // The active session, then the user token + TokenStatistics for the
            // logonId, then the session user name. Any failure means no active
            // user - a half-resolved identity is never reported.
            if (!TryReadActiveSession(out sessionId)) return false;
            if (!TryReadLogonId(sessionId, out logonId)) return false;
            username = SessionUserName(sessionId);
            return username.Length > 0;
        }

        /// <summary>
        /// The active session: the active console session when it is WTSActive,
        /// otherwise the first WTSActive session (an RDP session), otherwise
        /// none. When session enumeration is unavailable the raw console session
        /// id is used as the legacy fallback.
        /// </summary>
        private static bool TryReadActiveSession(out int sessionId)
        {
            sessionId = -1;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                uint console = SessionHelper.WTSGetActiveConsoleSessionId();
                int count = 0;
                bool enumerated = false;
                try
                {
                    enumerated = SessionHelper.WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buffer, out count);
                }
                catch
                {
                    enumerated = false;
                }
                if (enumerated && buffer != IntPtr.Zero && count > 0)
                {
                    int size = Marshal.SizeOf(typeof(SessionHelper.WTS_SESSION_INFO));
                    int firstActive = -1;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr item = (IntPtr)((long)buffer + ((long)i * size));
                        SessionHelper.WTS_SESSION_INFO session =
                            (SessionHelper.WTS_SESSION_INFO)Marshal.PtrToStructure(item, typeof(SessionHelper.WTS_SESSION_INFO));
                        if (session.State != WTSActive) continue;
                        if (session.SessionID == (int)console)
                        {
                            sessionId = session.SessionID;
                            return true;
                        }
                        if (firstActive < 0) firstActive = session.SessionID;
                    }
                    if (firstActive >= 0)
                    {
                        sessionId = firstActive;
                        return true;
                    }
                    return false;   // sessions enumerated, none active: no active user
                }
                if (console != 0xFFFFFFFF)
                {
                    sessionId = (int)console;   // legacy fallback (no session enumeration)
                    return true;
                }
                return false;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    try { SessionHelper.WTSFreeMemory(buffer); } catch { }
                }
            }
        }

        private static string SessionUserName(int sessionId)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int bytes = 0;
                if (!SessionHelper.WTSQuerySessionInformation(IntPtr.Zero, (uint)sessionId, WTSUserName, out buffer, out bytes))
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
                    try { SessionHelper.WTSFreeMemory(buffer); } catch { }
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
                if (!SessionHelper.WTSQueryUserToken((uint)sessionId, out token))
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
                    try { SessionHelper.CloseHandle(token); } catch { }
                }
            }
        }

        private static long ToInt64(LUID value)
        {
            return (long)(((ulong)value.HighPart << 32) | value.LowPart);
        }

        private const int WTSActive = 0;
        private const int WTSUserName = 5;
        private const int TokenStatisticsClass = 10;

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
    /// Read-only provisioned device credentials from
    /// HKLM\SOFTWARE\NetGuard (SYSTEM/Administrators-readable machine state).
    /// TryRead() returns null exactly when the device is not provisioned, and
    /// this provider never creates or writes a default device secret: real
    /// provisioning is Task 14. A partial or malformed credential (missing
    /// keyId, invalid hex, secret under 256 bits) reads as missing.
    /// </summary>
    public sealed class WatchV1CredentialProvider : IWatchV1CredentialProvider
    {
        public const string DeviceIdValueName = "WatchDeviceId";
        public const string KeyIdValueName = "WatchKeyId";
        public const string DeviceSecretValueName = "WatchDeviceSecret";
        public const int MinSecretBytes = 32;   // at least 256 bits

        public WatchV1Credential TryRead()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(NgStorage.RegistryKeyPath, false))
                {
                    if (key == null) return null;
                    string deviceId = key.GetValue(DeviceIdValueName) as string;
                    string keyId = key.GetValue(KeyIdValueName) as string;
                    string secretHex = key.GetValue(DeviceSecretValueName) as string;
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
}
