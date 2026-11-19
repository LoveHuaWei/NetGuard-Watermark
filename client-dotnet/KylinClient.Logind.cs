using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace NetGuard.Kylin
{
    /// <summary>Distinct logind and audit facts; neither is a Windows session/LUID.</summary>
    public sealed class KylinLoginSession
    {
        public KylinLoginSession()
        {
            SessionId = "";
            Username = "";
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
                var stdout = process.StandardOutput.ReadToEndAsync();
                var stderr = process.StandardError.ReadToEndAsync();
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
                string error = stderr.GetAwaiter().GetResult();
                if (error != null) { /* Drain stderr without including it in logs/results. */ }
                return new LogindProcessResult
                {
                    ExitCode = process.ExitCode,
                    StandardOutput = stdout.GetAwaiter().GetResult()
                };
            }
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

    /// <summary>
    /// Resolves logind through list-sessions/show-session and the selected leader's
    /// loginuid. Any timeout, nonzero exit, malformed/missing field, duplicate or
    /// read failure is unresolved. Only a successful empty/inactive enumeration is
    /// a resolved no-active-user state.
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
                    "--property=Name", "--property=State", "--property=Active", "--property=Leader"
                }, _timeoutMs);
                if (!Succeeded(shown) || shown.StandardOutput == null) return null;
                Dictionary<string, string> properties;
                if (!TryProperties(shown.StandardOutput, out properties)) return null;
                string name;
                string state;
                string active;
                string leaderText;
                if (!properties.TryGetValue("Name", out name)
                    || !properties.TryGetValue("State", out state)
                    || !properties.TryGetValue("Active", out active)
                    || !properties.TryGetValue("Leader", out leaderText))
                    return null;
                int leader;
                if (name.Length == 0 || !string.Equals(name, columns[2], StringComparison.Ordinal)
                    || (active != "yes" && active != "no")
                    || !int.TryParse(leaderText, NumberStyles.None, CultureInfo.InvariantCulture, out leader)
                    || leader <= 0)
                    return null;
                if (active == "yes" && state == "active")
                {
                    candidates.Add(new SessionCandidate
                    {
                        SessionId = sessionId,
                        Uid = uid,
                        Username = name,
                        LeaderPid = leader
                    });
                }
            }
            if (!sawEntry || candidates.Count == 0)
                return sawEntry ? KylinLoginSession.NoActiveSession : null;

            candidates.Sort((left, right) => string.CompareOrdinal(left.SessionId, right.SessionId));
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
                LoginUid = loginUid
            };
        }

        private static bool Succeeded(LogindProcessResult result)
        {
            return result != null && !result.TimedOut && result.ExitCode == 0;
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
                if (key != "Name" && key != "State" && key != "Active" && key != "Leader") return false;
                if (!properties.TryAdd(key, line.Substring(equals + 1))) return false;
            }
            return properties.Count == 4;
        }

        private sealed class SessionCandidate
        {
            internal string SessionId;
            internal uint Uid;
            internal string Username;
            internal int LeaderPid;
        }
    }
}
