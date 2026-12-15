using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace NetGuard.Kylin
{
    /// <summary>Distinct logind and audit facts; neither is a Windows session/LUID.</summary>
    public sealed class KylinLoginSession
    {
        public KylinLoginSession()
        {
            SessionId = "";
            Username = "";
            SessionType = "";
            Seat = "";
            Display = "";
            NoActiveReason = "";
        }

        public static KylinLoginSession NoActiveSession
        {
            get { return new KylinLoginSession { HasActiveSession = false }; }
        }

        public bool HasActiveSession { get; set; }
        public string SessionId { get; set; }
        public uint Uid { get; set; }
        public string Username { get; set; }
        public int LeaderPid { get; set; }
        public uint LoginUid { get; set; }
        public string SessionType { get; set; }
        public string Seat { get; set; }
        public string Display { get; set; }
        public string NoActiveReason { get; set; }
    }

    /// <summary>Returns null for every unresolved read, never for a fabricated logout.</summary>
    public interface ILoginSessionSource
    {
        KylinLoginSession ReadActiveSession();
    }

    public sealed class LogindProcessResult
    {
        public LogindProcessResult() { StandardOutput = ""; }
        public bool TimedOut { get; set; }
        /// <summary>
        /// True when stdout or stderr exceeded the bounded read (byte cap or
        /// bounded drain window): the output is not trustworthy and the read is
        /// unresolved even if the process exited successfully.
        /// </summary>
        public bool Overflow { get; set; }
        public int ExitCode { get; set; }
        public string StandardOutput { get; set; }
    }

    public interface ILogindProcessRunner
    {
        LogindProcessResult Run(string fileName, IList<string> arguments, int timeoutMs);
    }

    public interface ILoginUidReader
    {
        bool TryReadLoginUid(int processId, out uint loginUid);
    }

    /// <summary>Read-only Process adapter. No shell and no mutating loginctl command.</summary>
    public sealed class SystemLogindProcessRunner : ILogindProcessRunner
    {
        /// <summary>Bounded read cap for each loginctl stream (stdout, stderr).</summary>
        public const int MaxStreamBytes = 1024 * 1024;
        private const int DrainTimeoutMs = 1000;

        public LogindProcessResult Run(string fileName, IList<string> arguments, int timeoutMs)
        {
            if (!OperatingSystem.IsLinux())
                return new LogindProcessResult { ExitCode = -1, StandardOutput = "" };
            if (string.IsNullOrEmpty(fileName)) throw new ArgumentException("fileName is required", "fileName");
            if (arguments == null) throw new ArgumentNullException("arguments");
            ProcessStartInfo start = new ProcessStartInfo
            {
                FileName = fileName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            for (int i = 0; i < arguments.Count; i++) start.ArgumentList.Add(arguments[i]);
            using (Process process = new Process { StartInfo = start })
            {
                if (!process.Start()) throw new IOException("loginctl did not start");
                // Bounded from the first byte: a local user piling up logind
                // sessions (or any other unbounded producer) must not allocate
                // the whole stream before the caps are applied. The identity
                // read stays inside the tracker gate for its whole duration.
                Task<string> stdout = ReadBoundedAsync(process.StandardOutput, MaxStreamBytes);
                Task<string> stderr = ReadBoundedAsync(process.StandardError, MaxStreamBytes);
                if (!process.WaitForExit(timeoutMs))
                {
                    try { process.Kill(true); } catch { }
                    try { process.WaitForExit(1000); } catch { }
                    // Bounded drain only: an unkillable loginctl (hung dbus) must
                    // not pin the identity gate forever on stream completion. The
                    // outputs are discarded on this path; only the successful path
                    // below drains both streams.
                    try { stdout.Wait(1000); } catch { }
                    try { stderr.Wait(1000); } catch { }
                    return new LogindProcessResult { TimedOut = true, ExitCode = -1 };
                }
                process.WaitForExit();
                // The process exited; both streams must still complete within the
                // bounded drain window (a grandchild holding the pipe open cannot
                // pin the identity gate) and within the byte cap.
                if (!stdout.Wait(DrainTimeoutMs) || !stderr.Wait(DrainTimeoutMs))
                    return new LogindProcessResult { Overflow = true, ExitCode = -1 };
                string output = stdout.Result;
                string error = stderr.Result;
                if (output == null || error == null)
                    return new LogindProcessResult { Overflow = true, ExitCode = process.ExitCode };
                if (error.Length != 0) { /* Drain stderr without including it in logs/results. */ }
                return new LogindProcessResult
                {
                    ExitCode = process.ExitCode,
                    StandardOutput = output
                };
            }
        }

        /// <summary>
        /// Production bounded stream drain. Returns the exact decoded text, or
        /// null when the stream exceeds maxBytes (overflow). Reads in bounded
        /// chunks and counts the strict UTF-8 bytes of each chunk, so an
        /// unbounded producer never causes an unbounded allocation and overflow
        /// is returned before the rest of the stream is read.
        /// </summary>
        internal static async Task<string> ReadBoundedAsync(StreamReader reader, int maxBytes)
        {
            if (reader == null) throw new ArgumentNullException("reader");
            if (maxBytes <= 0) throw new ArgumentOutOfRangeException("maxBytes");
            char[] chunk = new char[8192];
            StringBuilder text = new StringBuilder();
            int totalBytes = 0;
            while (true)
            {
                int read = await reader.ReadAsync(chunk, 0, chunk.Length).ConfigureAwait(false);
                if (read <= 0) break;
                totalBytes += Encoding.UTF8.GetByteCount(chunk, 0, read);
                if (totalBytes > maxBytes) return null;
                text.Append(chunk, 0, read);
            }
            return text.ToString();
        }
    }

    /// <summary>The only procfs read: /proc/&lt;selected-logind-leader&gt;/loginuid.</summary>
    public sealed class ProcLoginUidReader : ILoginUidReader
    {
        public bool TryReadLoginUid(int processId, out uint loginUid)
        {
            loginUid = 0;
            if (!OperatingSystem.IsLinux() || processId <= 0) return false;
            try
            {
                string path = Path.Combine("/proc", processId.ToString(CultureInfo.InvariantCulture), "loginuid");
                string text = File.ReadAllText(path, Encoding.ASCII).Trim();
                if (!uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out loginUid)) return false;
                if (loginUid == uint.MaxValue) return false; // audit's unset sentinel
                return true;
            }
            catch { loginUid = 0; return false; }
        }
    }

    public sealed class KylinLoginPage
    {
        public KylinLoginPage()
        {
            Display = "";
            XauthorityPath = "";
            FailureReason = "";
        }

        public bool Resolved;
        public string Display;
        public string XauthorityPath;
        public string FailureReason;
    }

    public interface ILoginPageResolver
    {
        KylinLoginPage Resolve(KylinLoginSession session);
    }

    /// <summary>Resolves the selected graphical leader's X11 display and credentials.</summary>
    public sealed class KylinLoginPageResolver : ILoginPageResolver
    {
        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);
        private static readonly object PasswdGate = new object();
        private readonly Func<int, byte[]> _environReader;
        private readonly Func<uint, string> _homeProvider;

        public KylinLoginPageResolver(Func<int, byte[]> environReader = null,
            Func<uint, string> homeProvider = null)
        {
            _environReader = environReader ?? ReadProcEnviron;
            _homeProvider = homeProvider ?? ReadHomeDirectory;
        }

        public KylinLoginPage Resolve(KylinLoginSession session)
        {
            if (session == null || !session.HasActiveSession || session.LeaderPid <= 0)
                return Failure("session-not-active");

            byte[] environ;
            try { environ = _environReader(session.LeaderPid); }
            catch { return Failure("environ-read-failed"); }
            Dictionary<string, string> variables;
            if (!TryEnviron(environ, out variables)) return Failure("environ-malformed");
            string display;
            if (!variables.TryGetValue("DISPLAY", out display) || display.Length == 0)
                return Failure("display-missing");

            string xauthority;
            if (!variables.TryGetValue("XAUTHORITY", out xauthority) || xauthority.Length == 0)
            {
                string home;
                try { home = _homeProvider(session.Uid); }
                catch { return Failure("home-lookup-failed"); }
                if (string.IsNullOrEmpty(home)) return Failure("home-directory-missing");
                xauthority = home + "/.Xauthority";
            }

            return new KylinLoginPage
            {
                Resolved = true,
                Display = display,
                XauthorityPath = xauthority,
                FailureReason = ""
            };
        }

        private static KylinLoginPage Failure(string reason)
        {
            return new KylinLoginPage { Resolved = false, FailureReason = reason };
        }

        private static bool TryEnviron(byte[] environ, out Dictionary<string, string> variables)
        {
            variables = null;
            if (environ == null) return false;
            string text;
            try { text = StrictUtf8.GetString(environ); }
            catch (DecoderFallbackException) { return false; }
            variables = new Dictionary<string, string>(StringComparer.Ordinal);
            string[] entries = text.Split(new char[] { '\0' }, StringSplitOptions.None);
            for (int i = 0; i < entries.Length; i++)
            {
                if (entries[i].Length == 0) continue;
                int equals = entries[i].IndexOf('=');
                if (equals <= 0 || !variables.TryAdd(entries[i].Substring(0, equals),
                    entries[i].Substring(equals + 1))) return false;
            }
            return true;
        }

        private static byte[] ReadProcEnviron(int leaderPid)
        {
            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("procfs environ is available only on Linux");
            if (leaderPid <= 0) throw new ArgumentOutOfRangeException("leaderPid");
            string path = Path.Combine("/proc", leaderPid.ToString(CultureInfo.InvariantCulture), "environ");
            return File.ReadAllBytes(path);
        }

        private static string ReadHomeDirectory(uint uid)
        {
            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("getpwuid is available only on Linux");
            // getpwuid returns storage owned by libc; copy the path while serialized.
            lock (PasswdGate)
            {
                IntPtr record = GetPwUid(uid);
                if (record == IntPtr.Zero) throw new IOException("getpwuid returned no passwd record");
                PasswdNative passwd = Marshal.PtrToStructure<PasswdNative>(record);
                if (passwd.Directory == IntPtr.Zero) throw new IOException("getpwuid returned no home directory");
                string home = Marshal.PtrToStringUTF8(passwd.Directory);
                if (string.IsNullOrEmpty(home)) throw new IOException("getpwuid returned an empty home directory");
                return home;
            }
        }

        [DllImport("libc", EntryPoint = "getpwuid")]
        private static extern IntPtr GetPwUid(uint uid);

        [StructLayout(LayoutKind.Sequential)]
        private struct PasswdNative
        {
            public IntPtr Name;
            public IntPtr Password;
            public uint Uid;
            public uint Gid;
            public IntPtr Gecos;
            public IntPtr Directory;
            public IntPtr Shell;
        }
    }

    /// <summary>
    /// Resolves logind through list-sessions/show-session and the selected leader's
    /// loginuid. Any timeout, nonzero exit, malformed/missing field, duplicate or
    /// read failure is unresolved. A fully parsed enumeration without exactly one
    /// active x11 user session returns a resolved no-active state with NoActiveReason.
    /// </summary>
    public sealed class LogindSessionSource : ILoginSessionSource
    {
        public const int DefaultTimeoutMs = 2000;
        /// <summary>Nonempty list-sessions rows above this cap fail unresolved before any show-session.</summary>
        public const int MaxEnumeratedSessions = 64;
        private readonly ILogindProcessRunner _process;
        private readonly ILoginUidReader _loginuids;
        private readonly int _timeoutMs;

        public LogindSessionSource(ILogindProcessRunner process = null,
            ILoginUidReader loginuids = null, int timeoutMs = DefaultTimeoutMs)
        {
            if (timeoutMs <= 0) throw new ArgumentOutOfRangeException("timeoutMs");
            _process = process ?? new SystemLogindProcessRunner();
            _loginuids = loginuids ?? new ProcLoginUidReader();
            _timeoutMs = timeoutMs;
        }

        public KylinLoginSession ReadActiveSession()
        {
            try { return ReadActiveSessionCore(); }
            catch { return null; }
        }

        private KylinLoginSession ReadActiveSessionCore()
        {
            LogindProcessResult listed = _process.Run("loginctl",
                new string[] { "list-sessions", "--no-legend", "--no-pager" }, _timeoutMs);
            if (!Succeeded(listed) || listed.StandardOutput == null) return null;
            if (string.IsNullOrWhiteSpace(listed.StandardOutput)) return KylinLoginSession.NoActiveSession;

            string[] lines = listed.StandardOutput.Split(new char[] { '\n' }, StringSplitOptions.None);
            // Bounded enumeration: a local user piling up logind sessions must not
            // slow every identity read by one show-session spawn (each with its own
            // timeout) per row. Above the cap the whole read is unresolved, decided
            // before any per-session command is issued.
            int nonemptyRows = 0;
            for (int i = 0; i < lines.Length; i++)
                if (lines[i].Trim().Length != 0) nonemptyRows++;
            if (nonemptyRows > MaxEnumeratedSessions) return null;
            List<SessionCandidate> candidates = new List<SessionCandidate>();
            HashSet<string> enumerated = new HashSet<string>(StringComparer.Ordinal);
            bool sawEntry = false;
            bool sawActiveWayland = false;
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0) continue;
                sawEntry = true;
                string[] columns = line.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                if (columns.Length < 3) return null;
                string sessionId = columns[0];
                uint uid;
                if (!enumerated.Add(sessionId) || !TryUInt(columns[1], out uid) || columns[2].Length == 0) return null;

                LogindProcessResult shown = _process.Run("loginctl", new string[]
                {
                    "show-session", sessionId,
                    "--property=Name", "--property=State", "--property=Active", "--property=Leader",
                    "--property=Type", "--property=Class", "--property=Seat", "--property=Display"
                }, _timeoutMs);
                if (!Succeeded(shown) || shown.StandardOutput == null) return null;
                Dictionary<string, string> properties;
                if (!TryProperties(shown.StandardOutput, out properties)) return null;
                string name;
                string state;
                string active;
                string leaderText;
                string type;
                string sessionClass;
                string seat;
                string display;
                if (!properties.TryGetValue("Name", out name)
                    || !properties.TryGetValue("State", out state)
                    || !properties.TryGetValue("Active", out active)
                    || !properties.TryGetValue("Leader", out leaderText)
                    || !properties.TryGetValue("Type", out type)
                    || !properties.TryGetValue("Class", out sessionClass)
                    || !properties.TryGetValue("Seat", out seat)
                    || !properties.TryGetValue("Display", out display))
                    return null;
                int leader;
                if (name.Length == 0 || !string.Equals(name, columns[2], StringComparison.Ordinal)
                    || state.Length == 0 || (active != "yes" && active != "no")
                    || !int.TryParse(leaderText, NumberStyles.None, CultureInfo.InvariantCulture, out leader)
                    || leader <= 0 || type.Length == 0 || sessionClass.Length == 0)
                    return null;
                bool activeSession = active == "yes" && state == "active";
                if (activeSession && type == "wayland") sawActiveWayland = true;
                if (activeSession && type == "x11" && sessionClass == "user")
                {
                    candidates.Add(new SessionCandidate
                    {
                        SessionId = sessionId,
                        Uid = uid,
                        Username = name,
                        LeaderPid = leader,
                        SessionType = type,
                        Seat = seat,
                        Display = display
                    });
                }
            }
            if (!sawEntry) return null;
            if (candidates.Count > 1)
                return new KylinLoginSession
                {
                    HasActiveSession = false,
                    NoActiveReason = "multi-graphical-session"
                };
            if (candidates.Count == 0)
                return new KylinLoginSession
                {
                    HasActiveSession = false,
                    NoActiveReason = sawActiveWayland ? "wayland-session" : ""
                };

            SessionCandidate selected = candidates[0];
            uint loginUid;
            if (!_loginuids.TryReadLoginUid(selected.LeaderPid, out loginUid) || loginUid == uint.MaxValue)
                return null;
            return new KylinLoginSession
            {
                HasActiveSession = true,
                SessionId = selected.SessionId,
                Uid = selected.Uid,
                Username = selected.Username,
                LeaderPid = selected.LeaderPid,
                LoginUid = loginUid,
                SessionType = selected.SessionType,
                Seat = selected.Seat,
                Display = selected.Display,
                NoActiveReason = ""
            };
        }

        private static bool Succeeded(LogindProcessResult result)
        {
            return result != null && !result.TimedOut && !result.Overflow && result.ExitCode == 0;
        }

        private static bool TryUInt(string text, out uint value)
        {
            return uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        }

        private static bool TryProperties(string output, out Dictionary<string, string> properties)
        {
            properties = new Dictionary<string, string>(StringComparer.Ordinal);
            string[] lines = output.Split(new char[] { '\n' }, StringSplitOptions.None);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0) continue;
                int equals = line.IndexOf('=');
                if (equals <= 0) return false;
                string key = line.Substring(0, equals);
                if (key != "Name" && key != "State" && key != "Active" && key != "Leader"
                    && key != "Type" && key != "Class" && key != "Seat" && key != "Display") return false;
                if (!properties.TryAdd(key, line.Substring(equals + 1))) return false;
            }
            return properties.Count == 8;
        }

        private sealed class SessionCandidate
        {
            internal string SessionId;
            internal uint Uid;
            internal string Username;
            internal int LeaderPid;
            internal string SessionType;
            internal string Seat;
            internal string Display;
        }
    }
}
