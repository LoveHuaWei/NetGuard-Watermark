// ============================================================================
// NetGuard Watch v1 identity resolution and persistence for the SYSTEM service
// (WatermarkService.WatchV1.cs) - Task 7 of the realtime policy watch plan.
//
//   WatchV1ConsoleIdentitySource   resolves the REAL active console identity:
//                                  the active session comes from the existing
//                                  WTS helper (WTSEnumerateSessions; the
//                                  deterministic selection prefers the active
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
//                                  a logout.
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
//                                  and the client test exe as well).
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
            uint console = SessionHelper.WTSGetActiveConsoleSessionId();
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
                if (!SessionHelper.WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buffer, out count))
                    return false;
                if (count < 0) count = 0;
                sessionIds = new int[count];
                sessionStates = new int[count];
                if (count == 0 || buffer == IntPtr.Zero) return true;
                int size = Marshal.SizeOf(typeof(SessionHelper.WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                {
                    IntPtr item = (IntPtr)((long)buffer + ((long)i * size));
                    SessionHelper.WTS_SESSION_INFO session =
                        (SessionHelper.WTS_SESSION_INFO)Marshal.PtrToStructure(item, typeof(SessionHelper.WTS_SESSION_INFO));
                    sessionIds[i] = session.SessionID;
                    sessionStates[i] = session.State;
                }
                return true;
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
    /// </summary>
    public sealed class WatchV1CredentialProvider : IWatchV1CredentialProvider
    {
        public const string CredentialSubKeyName = "WatchV1Credentials";
        public const string DeviceIdValueName = "WatchDeviceId";
        public const string KeyIdValueName = "WatchKeyId";
        public const string DeviceSecretValueName = "WatchDeviceSecret";
        public const int MinSecretBytes = 32;   // at least 256 bits

        public WatchV1Credential TryRead()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    NgStorage.RegistryKeyPath + "\\" + CredentialSubKeyName, false))
                {
                    if (key == null) return null;   // subkey not provisioned (Task 14 creates it)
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
}
