using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NetGuard.Guard;
using NetGuard.Kylin;

/// <summary>
/// Isolated net8 Kylin core tests. Every filesystem fixture lives below a fresh
/// temporary NG_INSTALL_ROOT/HOME pair. Windows permission checks observe only
/// the requested POSIX mode through a fake; they are not POSIX ACL evidence.
/// </summary>
internal static class KylinClientTests
{
    private const string CredentialSentinel = "kylin-test-credential-sentinel-not-a-secret";
    private const string ExpectedSafeBaseline =
        "policy_id=pol-local-safe-baseline\n" +
        "policy_rev=0\n" +
        "policy_hash=\n" +
        "watch_state=safe-baseline\n";

    private sealed class TestEntry
    {
        internal readonly string Name;
        internal readonly Action Body;
        internal readonly bool PrintsOwnPass;

        internal TestEntry(string name, Action body, bool printsOwnPass = false)
        {
            Name = name;
            Body = body;
            PrintsOwnPass = printsOwnPass;
        }
    }

    private sealed class PermissionRequest
    {
        internal string Path;
        internal int Mode;
    }

    private sealed class FakePosixPermissions : IPosixPermissions
    {
        internal readonly List<PermissionRequest> Requests = new List<PermissionRequest>();
        internal bool FailNextTemporaryWrite;

        public void SetMode(string path, int mode)
        {
            if (FailNextTemporaryWrite && path.EndsWith(".tmp", StringComparison.Ordinal))
            {
                FailNextTemporaryWrite = false;
                throw new IOException("injected chmod failure");
            }
            Requests.Add(new PermissionRequest { Path = path, Mode = mode });
        }
    }

    private sealed class GatedPosixPermissions : IPosixPermissions, IDisposable
    {
        private readonly bool _blockTemporaryWrite;
        internal readonly ManualResetEventSlim TemporaryWriteEntered = new ManualResetEventSlim(false);
        internal readonly ManualResetEventSlim ReleaseTemporaryWrite = new ManualResetEventSlim(false);

        internal GatedPosixPermissions(bool blockTemporaryWrite)
        {
            _blockTemporaryWrite = blockTemporaryWrite;
        }

        public void SetMode(string path, int mode)
        {
            Expect(mode == KylinPolicyStore.CredentialMode, "gated credential write requested a mode other than 0600");
            if (!path.EndsWith(".tmp", StringComparison.Ordinal)) return;
            TemporaryWriteEntered.Set();
            if (_blockTemporaryWrite && !ReleaseTemporaryWrite.Wait(10000))
                throw new IOException("timed out waiting to release the gated credential write");
        }

        public void Dispose()
        {
            TemporaryWriteEntered.Dispose();
            ReleaseTemporaryWrite.Dispose();
        }
    }

    private sealed class FakeDestinationLinkGuard : IDestinationLinkGuard
    {
        internal string LinkPath;

        public bool IsSymbolicLink(string path)
        {
            return path == LinkPath;
        }
    }

    private sealed class ThrowingDestinationLinkGuard : IDestinationLinkGuard
    {
        private readonly Exception _failure;

        internal ThrowingDestinationLinkGuard(Exception failure)
        {
            _failure = failure;
        }

        public bool IsSymbolicLink(string path)
        {
            throw _failure;
        }
    }

    private sealed class IsolatedInstall : IDisposable
    {
        private readonly string _tempRoot;
        private readonly string _oldInstallRoot;
        private readonly string _oldHome;
        private readonly string _oldUserProfile;
        private readonly string _oldSessionType;

        internal IsolatedInstall()
        {
            _tempRoot = Path.Combine(Path.GetTempPath(), "NetGuardKylinTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_tempRoot);
            InstallRoot = Path.Combine(_tempRoot, "install-root");
            Home = Path.Combine(_tempRoot, "home", "alice");
            PackageRoot = Path.Combine(_tempRoot, "public-package");
            _oldInstallRoot = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
            _oldHome = Environment.GetEnvironmentVariable("HOME");
            _oldUserProfile = Environment.GetEnvironmentVariable("USERPROFILE");
            _oldSessionType = Environment.GetEnvironmentVariable("XDG_SESSION_TYPE");
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", InstallRoot);
            Environment.SetEnvironmentVariable("HOME", Home);
            Environment.SetEnvironmentVariable("USERPROFILE", Path.Combine(_tempRoot, "systemprofile"));
            Environment.SetEnvironmentVariable("XDG_SESSION_TYPE", "x11");
        }

        internal string InstallRoot { get; private set; }
        internal string Home { get; private set; }
        internal string PackageRoot { get; private set; }
        internal string TempRoot { get { return _tempRoot; } }

        public void Dispose()
        {
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", _oldInstallRoot);
            Environment.SetEnvironmentVariable("HOME", _oldHome);
            Environment.SetEnvironmentVariable("USERPROFILE", _oldUserProfile);
            Environment.SetEnvironmentVariable("XDG_SESSION_TYPE", _oldSessionType);
            try { Directory.Delete(_tempRoot, true); } catch { }
        }
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static void ExpectNativeLayout<T>(int expectedSize, params string[] expectedOffsets) where T : struct
    {
        for (int i = 0; i < expectedOffsets.Length; i++)
        {
            string[] parts = expectedOffsets[i].Split(':');
            int actual = Marshal.OffsetOf<T>(parts[0]).ToInt32();
            int expected = int.Parse(parts[1], CultureInfo.InvariantCulture);
            Expect(actual == expected, typeof(T).Name + "." + parts[0]
                + " offset was " + actual + " instead of LP64 offset " + expected);
        }
        Expect(Marshal.SizeOf<T>() == expectedSize,
            typeof(T).Name + " size was " + Marshal.SizeOf<T>() + " instead of LP64 size " + expectedSize);
    }

    private static void ExpectNativeFieldType<T>(string fieldName, Type expectedType) where T : struct
    {
        FieldInfo field = typeof(T).GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        Expect(field != null && field.FieldType == expectedType,
            typeof(T).Name + "." + fieldName + " must be " + expectedType.Name);
    }

    private static void ExpectNativeImport(Type declaringType, string methodName, string library)
    {
        MethodInfo method = declaringType.GetMethod(methodName, BindingFlags.Static | BindingFlags.NonPublic);
        Expect(method != null, declaringType.Name + " is missing native import " + methodName);
        DllImportAttribute import = method.GetCustomAttribute<DllImportAttribute>();
        Expect(import != null && import.Value == library,
            methodName + " must import " + library);
    }

    private static T ExpectThrows<T>(Action body, string message) where T : Exception
    {
        try { body(); }
        catch (T ex) { return ex; }
        catch (Exception ex)
        {
            throw new Exception(message + " Actual exception: " + ex.GetType().Name);
        }
        throw new Exception(message + " No exception was thrown.");
    }

    private static byte[] ReadBytesThrough(FileStream stream)
    {
        stream.Position = 0;
        byte[] bytes = new byte[stream.Length];
        int read = 0;
        while (read < bytes.Length)
        {
            int chunk = stream.Read(bytes, read, bytes.Length - read);
            if (chunk <= 0) break;
            read += chunk;
        }
        Expect(read == bytes.Length, "the held file stream could not be read fully");
        return bytes;
    }

    private static bool SameBytes(byte[] left, byte[] right)
    {
        if (left == null || right == null || left.Length != right.Length) return false;
        for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
        return true;
    }

    private static int ReadBigEndianInt32(byte[] bytes, int offset)
    {
        return (bytes[offset] << 24) | (bytes[offset + 1] << 16)
            | (bytes[offset + 2] << 8) | bytes[offset + 3];
    }

    private static uint Adler32(byte[] bytes)
    {
        const uint Mod = 65521;
        uint a = 1;
        uint b = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            a = (a + bytes[i]) % Mod;
            b = (b + a) % Mod;
        }
        return (b << 16) | a;
    }

    private static string VaultPath(KylinPolicyStore store, string relative)
    {
        return Path.Combine(store.MachineDataRoot,
            (relative ?? "").Replace('\\', Path.DirectorySeparatorChar).Replace('/', Path.DirectorySeparatorChar));
    }

    private static string[] VaultFiles(KylinPolicyStore store)
    {
        string root = Path.Combine(store.MachineDataRoot, "vault");
        return Directory.Exists(root)
            ? Directory.GetFiles(root, "*.ngs", SearchOption.AllDirectories) : new string[0];
    }

    private static bool IsWithin(string candidate, string parent)
    {
        string fullCandidate = Path.GetFullPath(candidate);
        string fullParent = Path.GetFullPath(parent)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(fullParent, StringComparison.OrdinalIgnoreCase);
    }

    private static void ExpectCapabilities(KylinCapabilities actual, string os, string architecture,
        string displayServer, bool supported, bool degraded, string reason)
    {
        Expect(actual.OS == os, "capability OS mismatch: " + actual.OS);
        Expect(actual.Arch == architecture, "capability architecture mismatch: " + actual.Arch);
        Expect(actual.DisplayServer == displayServer, "capability display mismatch: " + actual.DisplayServer);
        Expect(actual.Supported == supported, "capability Supported mismatch for " + architecture + "/" + displayServer);
        Expect(actual.Degraded == degraded, "capability Degraded mismatch for " + architecture + "/" + displayServer);
        Expect(actual.Reason == reason, "capability Reason mismatch: " + actual.Reason);
        Expect(!actual.WdaEffective, "WDA must remain ineffective on every capability report");
    }

    private static void ExpectNoTemporaryFiles(string directory)
    {
        if (!Directory.Exists(directory)) return;
        string[] files = Directory.GetFiles(directory, "*.tmp", SearchOption.TopDirectoryOnly);
        Expect(files.Length == 0, "atomic write left a temporary file behind");
    }

    private const string WatchTestSecretHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    private sealed class LoginReadBarrier : IDisposable
    {
        internal readonly ManualResetEventSlim Entered = new ManualResetEventSlim(false);
        internal readonly ManualResetEventSlim Release = new ManualResetEventSlim(false);

        public void Dispose()
        {
            Entered.Dispose();
            Release.Dispose();
        }
    }

    private sealed class FakeLoginSessionSource : ILoginSessionSource
    {
        private readonly object _gate = new object();
        private readonly Queue<KylinLoginSession> _reads = new Queue<KylinLoginSession>();
        private LoginReadBarrier _nextBarrier;
        internal int ReadCount;

        internal FakeLoginSessionSource(params KylinLoginSession[] reads)
        {
            for (int i = 0; i < reads.Length; i++) _reads.Enqueue(reads[i]);
        }

        internal LoginReadBarrier BlockNextRead()
        {
            lock (_gate)
            {
                Expect(_nextBarrier == null, "a login read barrier is already armed");
                _nextBarrier = new LoginReadBarrier();
                return _nextBarrier;
            }
        }

        public KylinLoginSession ReadActiveSession()
        {
            LoginReadBarrier barrier;
            lock (_gate)
            {
                barrier = _nextBarrier;
                _nextBarrier = null;
            }
            if (barrier != null)
            {
                barrier.Entered.Set();
                if (!barrier.Release.Wait(5000))
                    throw new TimeoutException("timed out waiting to release the gated login read");
            }
            lock (_gate)
            {
                ReadCount++;
                return _reads.Count == 0 ? null : _reads.Dequeue();
            }
        }
    }

    private sealed class FakeX11Screen : IX11Screen
    {
        internal readonly List<KylinVisualFrame> Frames = new List<KylinVisualFrame>();
        internal readonly Queue<int> LuminanceQueue = new Queue<int>();
        internal KylinX11Output[] ConnectOutputs = new KylinX11Output[0];
        // Null default = "no fresh read available"; the daemon then plans from the
        // Connect snapshot. Set to simulate an XRandR geometry change between ticks.
        internal KylinX11Output[] ReadOutputs;
        internal KylinCaptureFrame CaptureFrame;
        internal string DisplayName;
        internal string XauthorityPath;
        internal string ConnectFailureReason;
        internal int RaiseCount;
        internal int DisposeCount;

        public bool IsConnected { get; private set; }
        public string FailureReason { get; private set; } = "";

        public KylinX11Session Connect(string displayName, string xauthorityPath)
        {
            DisplayName = displayName;
            XauthorityPath = xauthorityPath;
            if (!string.IsNullOrEmpty(ConnectFailureReason))
            {
                IsConnected = false;
                FailureReason = ConnectFailureReason;
                return new KylinX11Session
                {
                    Connected = false,
                    FailureReason = ConnectFailureReason,
                    Outputs = new KylinX11Output[0]
                };
            }
            IsConnected = true;
            FailureReason = "";
            return new KylinX11Session
            {
                Connected = true,
                FailureReason = "",
                Outputs = ConnectOutputs
            };
        }

        public KylinX11Output[] TryReadOutputs()
        {
            return ReadOutputs;
        }

        public void Present(KylinVisualFrame frame)
        {
            Frames.Add(frame);
        }

        public void Raise()
        {
            RaiseCount++;
        }

        public int SampleLuminance(KylinRect rect)
        {
            if (!IsConnected) throw new InvalidOperationException("X11 screen is not connected");
            if (LuminanceQueue.Count == 0) throw new InvalidOperationException("no scripted luminance");
            return LuminanceQueue.Dequeue();
        }

        public KylinCaptureFrame CaptureFullScreen()
        {
            if (!IsConnected) throw new InvalidOperationException("X11 screen is not connected");
            return CaptureFrame;
        }

        public void Dispose()
        {
            DisposeCount++;
            IsConnected = false;
        }
    }

    private sealed class FakeX11ScreenFactory : IX11ScreenFactory
    {
        private readonly IX11Screen _screen;
        internal int CreateCount;

        internal FakeX11ScreenFactory(IX11Screen screen)
        {
            _screen = screen;
        }

        public IX11Screen Create()
        {
            CreateCount++;
            return _screen;
        }
    }

    private sealed class FakeClipboard : IX11Clipboard
    {
        private readonly object _gate = new object();
        private readonly Queue<bool> _reads;
        internal bool HasImage;
        private int _callCount;

        internal FakeClipboard(params bool[] reads)
        {
            _reads = new Queue<bool>(reads ?? new bool[0]);
        }

        internal int CallCount { get { lock (_gate) return _callCount; } }

        public bool TryHasImageTarget()
        {
            lock (_gate)
            {
                _callCount++;
                return _reads.Count == 0 ? HasImage : _reads.Dequeue();
            }
        }
    }

    private sealed class RecordingCaptureEngine : ICaptureEngine
    {
        private readonly ICaptureEngine _inner;
        private int _callCount;
        internal byte[] LastPng;

        internal RecordingCaptureEngine(ICaptureEngine inner)
        {
            _inner = inner;
        }

        internal int CallCount { get { return Volatile.Read(ref _callCount); } }

        public byte[] CapturePng()
        {
            byte[] png = _inner.CapturePng();
            LastPng = png;
            Interlocked.Increment(ref _callCount);
            return png;
        }
    }

    private sealed class FakeLoginPageResolver : ILoginPageResolver
    {
        internal KylinLoginPage Result = new KylinLoginPage
        {
            Resolved = true,
            Display = ":0",
            XauthorityPath = "/home/alice/.Xauthority",
            FailureReason = ""
        };

        public KylinLoginPage Resolve(KylinLoginSession session)
        {
            return Result;
        }
    }

    private sealed class FakeServerEndpointSource : IServerEndpointSource
    {
        private readonly string _endpoint;
        internal FakeServerEndpointSource(string endpoint) { _endpoint = endpoint; }
        public string TryRead() { return _endpoint; }
    }

    private sealed class DaemonRun : IDisposable
    {
        private readonly CancellationTokenSource _cancellation = new CancellationTokenSource();
        private readonly Thread _thread;
        private Exception _error;
        private int _exitCode = -1;

        internal DaemonRun(KylinWatermarkDaemon daemon)
        {
            _thread = new Thread(() =>
            {
                try { _exitCode = daemon.Run(_cancellation.Token); }
                catch (Exception ex) { _error = ex; }
            });
            _thread.IsBackground = true;
            _thread.Start();
        }

        internal void WaitUntil(Func<bool> condition, string message)
        {
            Stopwatch elapsed = Stopwatch.StartNew();
            while (!condition() && elapsed.ElapsedMilliseconds < 5000) Thread.Sleep(2);
            Expect(condition(), message);
        }

        public void Dispose()
        {
            _cancellation.Cancel();
            Expect(_thread.Join(5000), "the daemon did not stop after cancellation");
            Expect(_error == null, "the daemon background loop threw: " + _error);
            Expect(_exitCode == 0, "the daemon returned " + _exitCode + " instead of 0 after cancellation");
            _cancellation.Dispose();
        }
    }

    private static void WithDaemonTiming(Action body)
    {
        int sessionPoll = KylinWatermarkDaemon.SessionPollMs;
        int redraw = KylinWatermarkDaemon.DefaultRedrawMs;
        int reconnectMin = KylinWatermarkDaemon.ReconnectBackoffMinMs;
        int reconnectMax = KylinWatermarkDaemon.ReconnectBackoffMaxMs;
        KylinWatermarkDaemon.SessionPollMs = 2;
        KylinWatermarkDaemon.DefaultRedrawMs = 3;
        KylinWatermarkDaemon.ReconnectBackoffMinMs = 2;
        KylinWatermarkDaemon.ReconnectBackoffMaxMs = 5;
        try { body(); }
        finally
        {
            KylinWatermarkDaemon.SessionPollMs = sessionPoll;
            KylinWatermarkDaemon.DefaultRedrawMs = redraw;
            KylinWatermarkDaemon.ReconnectBackoffMinMs = reconnectMin;
            KylinWatermarkDaemon.ReconnectBackoffMaxMs = reconnectMax;
        }
    }

    private static KylinWatermarkDaemon DaemonForTest(KylinPolicyStore store,
        IServerEndpointSource endpoint, IKylinWatchTransportFactory transports,
        ILoginSessionSource sessions, ILoginPageResolver pages, IX11ScreenFactory screens,
        Action<string> log, IKylinIdentityStore identities, ICaptureEngine capture = null,
        KylinEvidenceVault vault = null, IX11Clipboard clipboard = null,
        Func<DateTime> clock = null, Func<string> evidenceKeyHash = null)
    {
        return new KylinWatermarkDaemon(store, endpoint, transports, sessions, pages, screens,
            () => "pc-001", clock ?? (() => new DateTime(2026, 12, 15, 9, 7, 0)), log, identities,
            new KylinPolicyGenerationStore(store, new FakePosixPermissions()),
            capture, vault, clipboard, evidenceKeyHash);
    }

    private static FakeX11Screen DaemonScreen()
    {
        FakeX11Screen screen = new FakeX11Screen();
        screen.ConnectOutputs = new KylinX11Output[]
        {
            new KylinX11Output { Name = "LVDS-1", X = 0, Y = 0, Width = 800, Height = 600 }
        };
        for (int i = 0; i < 10000; i++) screen.LuminanceQueue.Enqueue(200);
        return screen;
    }

    private static KylinLoginSession[] RepeatedSessions(KylinLoginSession session, int pairs)
    {
        KylinLoginSession[] sessions = new KylinLoginSession[pairs * 2];
        for (int i = 0; i < sessions.Length; i++) sessions[i] = session;
        return sessions;
    }

    private sealed class FakeLogindProcess : ILogindProcessRunner
    {
        private readonly object _gate = new object();
        private readonly Queue<LogindProcessResult> _results = new Queue<LogindProcessResult>();
        internal readonly List<string> Commands = new List<string>();

        internal FakeLogindProcess(params LogindProcessResult[] results)
        {
            for (int i = 0; i < results.Length; i++) _results.Enqueue(results[i]);
        }

        public LogindProcessResult Run(string fileName, IList<string> arguments, int timeoutMs)
        {
            lock (_gate)
            {
                Commands.Add(fileName + " " + string.Join(" ", arguments));
                if (_results.Count == 0) throw new IOException("no scripted loginctl result");
                return _results.Dequeue();
            }
        }
    }

    private sealed class FakeLoginUidReader : ILoginUidReader
    {
        private readonly object _gate = new object();
        private readonly Queue<uint> _values = new Queue<uint>();
        internal readonly List<int> ProcessIds = new List<int>();
        internal bool Success = true;

        internal FakeLoginUidReader(params uint[] values)
        {
            for (int i = 0; i < values.Length; i++) _values.Enqueue(values[i]);
        }

        public bool TryReadLoginUid(int processId, out uint loginUid)
        {
            lock (_gate)
            {
                ProcessIds.Add(processId);
                loginUid = _values.Count == 0 ? 0 : _values.Dequeue();
                return Success;
            }
        }
    }

    private sealed class MemoryIdentityStore : IKylinIdentityStore
    {
        private readonly object _gate = new object();
        private KylinIdentity _record;
        internal int SaveCount;

        internal MemoryIdentityStore(KylinIdentity record = null)
        {
            _record = record == null ? null : record.Clone();
        }

        public KylinIdentity Load() { lock (_gate) { return _record == null ? null : _record.Clone(); } }

        public void Save(KylinIdentity identity)
        {
            lock (_gate)
            {
                SaveCount++;
                _record = identity.Clone();
            }
        }
    }

    private sealed class FixedWatchWallClock : IWatchV1WallClock
    {
        internal long Ms;
        public long UtcNowUnixMs { get { return Ms; } }
    }

    private sealed class ZeroWatchUptimeClock : IWatchV1UptimeClock
    {
        public long UptimeMs { get { return 0; } }
    }

    private sealed class ScriptedWatchTransport : IWatchV1Transport
    {
        private readonly object _gate = new object();
        private readonly List<WatchV1TransportCallback> _callbacks = new List<WatchV1TransportCallback>();
        private readonly HashSet<int> _active = new HashSet<int>();
        internal readonly List<WatchV1TransportCall> Calls = new List<WatchV1TransportCall>();
        internal readonly List<WatchV1Attempt> Attempts = new List<WatchV1Attempt>();
        internal int AbortCount;
        internal int MaxActive;

        internal ScriptedWatchTransport()
        {
            Correlation = new WatchV1Correlation("000102030405060708090a0b0c0d0e0f");
        }

        public WatchV1Correlation Correlation { get; private set; }
        public WatchV1TimeRecovery Time { get { return null; } }
        public int ActiveCount { get { lock (_gate) { return _active.Count; } } }

        public WatchV1Attempt Begin(WatchV1TransportCall call, WatchV1TransportCallback onCompleted)
        {
            lock (_gate)
            {
                int index = Calls.Count;
                Calls.Add(call);
                _callbacks.Add(onCompleted);
                WatchV1Attempt attempt = Correlation.Begin(call.IdentityGeneration);
                Attempts.Add(attempt);
                _active.Add(index);
                MaxActive = Math.Max(MaxActive, _active.Count);
                return attempt;
            }
        }

        public void AbortCurrent()
        {
            lock (_gate)
            {
                AbortCount++;
                if (Calls.Count != 0) _active.Remove(Calls.Count - 1);
            }
        }

        internal void Fire(int index, WatchV1CompletionKind kind, WatchV1ValidatedResponse response = null)
        {
            WatchV1TransportCallback callback;
            WatchV1Attempt attempt;
            lock (_gate)
            {
                _active.Remove(index);
                callback = _callbacks[index];
                attempt = Attempts[index];
            }
            WatchV1AttemptCompletion completion = new WatchV1AttemptCompletion(
                kind != WatchV1CompletionKind.Timeout && kind != WatchV1CompletionKind.Aborted
                    && Correlation.IsCurrent(attempt.Id, attempt.Nonce),
                attempt, kind, response == null ? -1 : response.Status, null, response, null);
            callback(completion);
        }

        /// <summary>
        /// Delivers a completion for a still-tracked operation with IsCurrent == false,
        /// mirroring the shared transport's total-timeout versus late-response race.
        /// </summary>
        internal void FireNotCurrent(int index, WatchV1CompletionKind kind, WatchV1ValidatedResponse response = null)
        {
            WatchV1TransportCallback callback;
            WatchV1Attempt attempt;
            lock (_gate)
            {
                _active.Remove(index);
                callback = _callbacks[index];
                attempt = Attempts[index];
            }
            WatchV1AttemptCompletion completion = new WatchV1AttemptCompletion(
                false, attempt, kind, response == null ? -1 : response.Status, null, response, null);
            callback(completion);
        }
    }

    private sealed class ScriptedWatchTransportFactory : IKylinWatchTransportFactory
    {
        internal readonly ScriptedWatchTransport Transport = new ScriptedWatchTransport();
        private int _createCount;
        internal int CreateCount { get { return _createCount; } }
        public IWatchV1Transport Create(KylinCredential credential)
        {
            System.Threading.Interlocked.Increment(ref _createCount);
            return Transport;
        }
    }

    private sealed class FakeApmAsyncResult : IAsyncResult
    {
        private readonly object _state;
        internal FakeApmAsyncResult(object state) { _state = state; }
        public object AsyncState { get { return _state; } }
        public WaitHandle AsyncWaitHandle { get { return null; } }
        public bool CompletedSynchronously { get { return false; } }
        public bool IsCompleted { get { return false; } }
    }

    private sealed class FakeApmRequest : IWatchV1HttpRequest
    {
        internal readonly Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        internal AsyncCallback ResponseCallback;
        internal object ResponseState;
        internal int AbortCount;

        public void SetHeader(string name, string value) { Headers[name] = value; }
        public void SetContentType(string value) { throw new InvalidOperationException("GET has no content type"); }
        public void SetContentLength(long value) { throw new InvalidOperationException("GET has no content length"); }
        public IAsyncResult BeginGetRequestStream(AsyncCallback callback, object state)
        {
            throw new InvalidOperationException("GET must not request a body stream");
        }
        public Stream EndGetRequestStream(IAsyncResult result) { throw new InvalidOperationException("GET has no body"); }
        public IAsyncResult BeginGetResponse(AsyncCallback callback, object state)
        {
            ResponseCallback = callback;
            ResponseState = state;
            return new FakeApmAsyncResult(state);
        }
        public IWatchV1WebResponse EndGetResponse(IAsyncResult result)
        {
            throw new InvalidOperationException("the canonical fixture leaves the request in flight");
        }
        public void Abort() { AbortCount++; }
    }

    private sealed class FakeApmWire : IWatchV1HttpWire
    {
        internal readonly List<FakeApmRequest> Requests = new List<FakeApmRequest>();
        internal readonly List<string> Urls = new List<string>();
        public IWatchV1HttpRequest Create(string method, string url, long totalTimeoutMs)
        {
            Expect(method == "GET", "the canonical Watch request was not a GET");
            Expect(totalTimeoutMs == 35000, "the Watch total APM timeout was not timeoutMs + 7000");
            FakeApmRequest request = new FakeApmRequest();
            Requests.Add(request);
            Urls.Add(url);
            return request;
        }
    }

    private sealed class CapturingApmFactory : IKylinWatchTransportFactory
    {
        private readonly KylinApmTransportFactory _inner;
        internal IWatchV1Transport LastTransport;

        internal CapturingApmFactory(KylinApmTransportFactory inner) { _inner = inner; }
        public IWatchV1Transport Create(KylinCredential credential)
        {
            LastTransport = _inner.Create(credential);
            return LastTransport;
        }
    }

    private static LogindProcessResult LogindOutput(string output)
    {
        return new LogindProcessResult { ExitCode = 0, StandardOutput = output };
    }

    private static KylinLoginSession LoginSession(string sessionId, uint uid, uint loginUid, string username = "alice")
    {
        return new KylinLoginSession
        {
            HasActiveSession = true,
            SessionId = sessionId,
            Uid = uid,
            LoginUid = loginUid,
            Username = username,
            LeaderPid = 4321
        };
    }

    private static KylinIdentity NoActiveIdentity(long generation)
    {
        return new KylinIdentity
        {
            Resolved = true,
            DeviceId = "PC-001",
            Hostname = "pc-001",
            Username = "",
            LoginSessionId = "",
            LoginUid = 0,
            IdentityGeneration = generation,
            Provisioned = true
        };
    }

    private static void SaveWatchTestCredential(KylinPolicyStore store)
    {
        string json = "{\"deviceId\":\"PC-001\",\"keyId\":\"key-001\",\"secretHex\":\""
            + WatchTestSecretHex + "\"}";
        store.SaveCredential(Encoding.UTF8.GetBytes(json));
    }

    private static KylinWatchClient WatchClient(KylinPolicyStore store, ILoginSessionSource source,
        IKylinIdentityStore identities, IKylinWatchTransportFactory transports,
        KylinPolicyGenerationStore generations = null)
    {
        return new KylinWatchClient(store, new KylinIdentityTracker(source, identities),
            "http://kylin.test", "pc-001", transports, null,
            generations ?? new KylinPolicyGenerationStore(store, new FakePosixPermissions()));
    }

    private static string CanonicalPolicyText()
    {
        return "template={username}\n" +
            "effective_policy_id=pol-default-01\n" +
            "effective_rev=41\n" +
            "effective_hash=sha256:" + new string('a', 64) + "\n";
    }

    private static void SaveCanonicalTuple(KylinPolicyStore store)
    {
        store.SavePolicy(CanonicalPolicyText());
    }

    private static WatchV1Tuple CanonicalTuple()
    {
        return new WatchV1Tuple
        {
            PolicyId = "pol-default-01",
            EffectiveRev = 41,
            EffectiveHash = "sha256:" + new string('a', 64)
        };
    }

    private static void ExpectTuple(WatchV1Tuple actual, WatchV1Tuple expected, string context)
    {
        if (actual == null) { throw new Exception(context + ": the applied tuple was null"); }
        Expect(string.Equals(actual.PolicyId, expected.PolicyId, StringComparison.Ordinal),
            context + ": PolicyId was '" + actual.PolicyId + "' instead of '" + expected.PolicyId + "'");
        Expect(actual.EffectiveRev == expected.EffectiveRev,
            context + ": EffectiveRev was " + actual.EffectiveRev + " instead of " + expected.EffectiveRev);
        Expect(string.Equals(actual.EffectiveHash, expected.EffectiveHash, StringComparison.Ordinal),
            context + ": EffectiveHash was '" + actual.EffectiveHash + "' instead of '" + expected.EffectiveHash + "'");
    }

    private static string Hex(byte[] bytes)
    {
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }

    private static void Kylin_CapabilitiesRejectLoongArchAndWayland()
    {
        ExpectCapabilities(KylinCapabilities.Probe("linux", "Arm64", "X11"),
            "linux", "arm64", "x11", true, false, "");
        ExpectCapabilities(KylinCapabilities.Probe("Kylin", "X64", "x11"),
            "kylin", "x64", "x11", true, false, "");
        ExpectCapabilities(KylinCapabilities.Probe("linux", "LoongArch64", "X11"),
            "linux", "loongarch64", "x11", false, true, "unsupported-architecture");
        ExpectCapabilities(KylinCapabilities.Probe("linux", "MIPS64EL", "x11"),
            "linux", "mips64el", "x11", false, true, "unsupported-architecture");
        ExpectCapabilities(KylinCapabilities.Probe("linux", "arm64", "Wayland"),
            "linux", "arm64", "wayland", true, true, "wayland-degraded");

        string[] missingArchitectures = new string[] { null, "", " \t " };
        for (int i = 0; i < missingArchitectures.Length; i++)
        {
            ExpectCapabilities(KylinCapabilities.Probe("linux", missingArchitectures[i], "x11"),
                "linux", "unknown", "x11", false, true, "unsupported-architecture");
        }

        string[] unknownDisplays = new string[] { null, "", " \t ", "mir", "TTY" };
        string[] normalizedDisplays = new string[] { "unknown", "unknown", "unknown", "mir", "tty" };
        for (int i = 0; i < unknownDisplays.Length; i++)
        {
            ExpectCapabilities(KylinCapabilities.Probe("linux", "x64", unknownDisplays[i]),
                "linux", "x64", normalizedDisplays[i], true, true, "display-server-degraded");
        }
    }

    private static void Kylin_PolicyStoreAtomicWriteAndCredentialAcl()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            store.SavePolicy("policy-one");
            store.SavePolicy("policy-two");

            Expect(store.LoadPolicy() == "policy-two", "the last atomic policy replacement was not visible");
            Expect(File.Exists(store.CredentialPath), "the provisioned credential was not stored in the machine root");
            Expect(permissions.Requests.Count >= 2, "credential creation did not request POSIX modes");
            bool finalCredentialMode = false;
            for (int i = 0; i < permissions.Requests.Count; i++)
            {
                Expect(permissions.Requests[i].Mode == 384, "a credential write requested a mode other than 0600");
                if (permissions.Requests[i].Path == store.CredentialPath) finalCredentialMode = true;
            }
            Expect(finalCredentialMode, "0600 was not requested for the final credential path");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            ExpectNoTemporaryFiles(store.MachineDataRoot);
        }
    }

    private static void Kylin_UserAndMachineRootsNeverUseSystemProfile()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            string expectedConfig = Path.Combine(isolated.InstallRoot, "etc", "netguard");
            string expectedData = Path.Combine(isolated.InstallRoot, "var", "lib", "netguard");
            string expectedUser = Path.Combine(isolated.Home, ".local", "share", "netguard");
            Expect(store.MachineConfigRoot == expectedConfig, "NG_INSTALL_ROOT did not override the machine config root");
            Expect(store.MachineDataRoot == expectedData, "NG_INSTALL_ROOT did not override the machine data root");
            Expect(store.UserDataRoot == expectedUser, "the user data root did not come from the isolated HOME");
            Expect(store.UserStagingRoot == Path.Combine(expectedUser, "staging"), "user staging was not separated");
            Expect(!IsWithin(store.UserDataRoot, store.MachineDataRoot), "user data escaped into the machine data root");
            Expect(!IsWithin(store.UserDataRoot, store.MachineConfigRoot), "user data escaped into the machine config root");

            string[] paths = new string[]
            {
                store.MachineConfigRoot, store.MachineDataRoot, store.UserDataRoot, store.UserStagingRoot
            };
            for (int i = 0; i < paths.Length; i++)
                Expect(paths[i].IndexOf("systemprofile", StringComparison.OrdinalIgnoreCase) < 0,
                    "a Kylin path used the Windows systemprofile directory");

            ExpectThrows<InvalidOperationException>(
                () => new KylinPolicyStore(new FakePosixPermissions(), Path.Combine(isolated.TempRoot, "systemprofile", "alice")),
                "an explicit systemprofile user root was accepted");

            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", isolated.Home);
            ExpectThrows<InvalidOperationException>(() => new KylinPolicyStore(new FakePosixPermissions()),
                "machine roots inside the resolved HOME were accepted");
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", isolated.InstallRoot);
        }
    }

    private static void Kylin_PackageContainsNoSecret()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            store.SavePolicy("policy_id=public-policy\n");
            store.ExportPublicPackage(isolated.PackageRoot);

            string[] files = Directory.GetFiles(isolated.PackageRoot, "*", SearchOption.AllDirectories);
            Expect(files.Length == 1, "the public package contained unexpected files");
            Expect(Path.GetFileName(files[0]) == "policy.cache", "the public package did not contain exactly the public policy");
            for (int i = 0; i < files.Length; i++)
            {
                string text = File.ReadAllText(files[i], Encoding.UTF8);
                Expect(text.IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0,
                    "the public package leaked the credential sentinel");
            }
            Expect(!File.Exists(Path.Combine(isolated.PackageRoot, Path.GetFileName(store.CredentialPath))),
                "the public package contained the credential file");
        }
    }

    private static void Kylin_PackagePublicationFailureCleansTemporaryFiles()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_PackagePublicationFailureCleansTemporaryFiles requires Windows replace semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            string policy = "policy_id=public-policy\npolicy_hash=" + new string('p', 32 * 1024 * 1024) + "\n";
            store.SavePolicy(policy);
            string destination = Path.Combine(isolated.PackageRoot, "policy.cache");
            ManualResetEventSlim blockerReady = new ManualResetEventSlim(false);
            ManualResetEventSlim destinationHeld = new ManualResetEventSlim(false);
            ManualResetEventSlim releaseDestination = new ManualResetEventSlim(false);
            ManualResetEventSlim stopBlocker = new ManualResetEventSlim(false);
            FileStream heldDestination = null;
            Exception blockerFailure = null;
            Thread blocker = new Thread(() =>
            {
                blockerReady.Set();
                try
                {
                    while (!stopBlocker.IsSet)
                    {
                        if (Directory.Exists(isolated.PackageRoot)
                            && Directory.GetFiles(isolated.PackageRoot, "*.tmp", SearchOption.TopDirectoryOnly).Length != 0)
                        {
                            heldDestination = new FileStream(
                                destination, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                            destinationHeld.Set();
                            releaseDestination.Wait(10000);
                            return;
                        }
                        Thread.Sleep(1);
                    }
                }
                catch (Exception ex)
                {
                    blockerFailure = ex;
                    destinationHeld.Set();
                }
            });
            blocker.IsBackground = true;

            Exception exportFailure = null;
            bool reachedTemporaryPublication = false;
            try
            {
                blocker.Start();
                Expect(blockerReady.Wait(2000), "the package replacement blocker did not start");
                try { store.ExportPublicPackage(isolated.PackageRoot); }
                catch (Exception ex) { exportFailure = ex; }
                reachedTemporaryPublication = destinationHeld.Wait(2000);
            }
            finally
            {
                stopBlocker.Set();
                releaseDestination.Set();
                if (blocker.IsAlive) blocker.Join(5000);
                if (heldDestination != null) heldDestination.Dispose();
                blockerReady.Dispose();
                destinationHeld.Dispose();
                releaseDestination.Dispose();
                stopBlocker.Dispose();
            }

            Expect(reachedTemporaryPublication, "export never created a same-directory temporary publication file");
            Expect(blockerFailure == null, "the package replacement blocker failed: " + blockerFailure);
            Expect(exportFailure is IOException || exportFailure is UnauthorizedAccessException,
                "export did not fail at the locked policy.cache replacement");
            Expect(new FileInfo(destination).Length == 0, "export damaged the pre-existing destination placeholder");
            ExpectNoTemporaryFiles(isolated.PackageRoot);

            File.Delete(destination);
            store.ExportPublicPackage(isolated.PackageRoot);
            Expect(File.ReadAllText(destination, Encoding.UTF8) == policy,
                "export did not recover after the replacement failure");
            ExpectNoTemporaryFiles(isolated.PackageRoot);
        }
    }

    private static void Kylin_MissingCredentialUsesSafeBaselineWithoutWatch()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            Expect(!store.HasProvisionedCredential, "a default credential appeared in an empty install root");
            Expect(!store.CanEnterWatch, "an unprovisioned client was allowed to enter Watch");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                "missing credentials did not select the independent exact SafeBaseline fields");
            Expect(store.LoadPolicy().IndexOf("credential", StringComparison.OrdinalIgnoreCase) < 0
                && store.LoadPolicy().IndexOf("device_id", StringComparison.OrdinalIgnoreCase) < 0
                && store.LoadPolicy().IndexOf("v1", StringComparison.OrdinalIgnoreCase) < 0,
                "SafeBaseline contained credential or v1 identity material");

            store.SavePolicy("previous-user-policy");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                "an unprovisioned client consumed cached policy instead of SafeBaseline");
            Expect(!store.CanEnterWatch, "a cached policy substituted for provisioning");
            Expect(!File.Exists(store.CredentialPath), "a policy write generated a credential");
        }
    }

    private static void Kylin_InvalidUtf8PolicyUsesSafeBaseline()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Directory.CreateDirectory(store.MachineDataRoot);
            File.WriteAllBytes(store.PolicyPath, new byte[] { 0x70, 0x6f, 0x6c, 0x69, 0x63, 0x79, 0x3d, 0xff });
            Expect(store.HasProvisionedCredential, "the invalid UTF8 fixture lost its credential");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                "a credential-present invalid UTF8 policy did not fail closed to SafeBaseline");
            Expect(store.CanEnterWatch, "the invalid policy changed the independent provisioning gate");
        }
    }

    private static void Kylin_PolicyStoreSerializesSameProcessWriters()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        using (GatedPosixPermissions firstPermissions = new GatedPosixPermissions(true))
        using (GatedPosixPermissions secondPermissions = new GatedPosixPermissions(false))
        {
            KylinPolicyStore first = new KylinPolicyStore(firstPermissions);
            KylinPolicyStore second = new KylinPolicyStore(secondPermissions);
            Exception firstFailure = null;
            Exception secondFailure = null;
            ManualResetEventSlim secondStarted = new ManualResetEventSlim(false);
            Task firstWriter = null;
            Task secondWriter = null;
            bool firstEntered = false;
            bool secondCallStarted = false;
            bool secondCompletedEarly = false;
            bool secondEnteredEarly = false;
            bool writersDrained = false;
            try
            {
                firstWriter = Task.Run(() =>
                {
                    try { first.SaveCredential(Encoding.UTF8.GetBytes("first-credential")); }
                    catch (Exception ex) { firstFailure = ex; }
                });
                firstEntered = firstPermissions.TemporaryWriteEntered.Wait(2000);
                if (firstEntered)
                {
                    secondWriter = Task.Run(() =>
                    {
                        secondStarted.Set();
                        try { second.SaveCredential(Encoding.UTF8.GetBytes("second-credential")); }
                        catch (Exception ex) { secondFailure = ex; }
                    });
                    secondCallStarted = secondStarted.Wait(2000);
                    if (secondCallStarted)
                    {
                        secondCompletedEarly = Task.WhenAny(secondWriter, Task.Delay(500)).GetAwaiter().GetResult() == secondWriter;
                        secondEnteredEarly = secondPermissions.TemporaryWriteEntered.Wait(0);
                    }
                }
            }
            finally
            {
                firstPermissions.ReleaseTemporaryWrite.Set();
                if (firstWriter != null && secondWriter != null)
                    writersDrained = Task.WaitAll(new Task[] { firstWriter, secondWriter }, 10000);
                else if (firstWriter != null)
                    writersDrained = firstWriter.Wait(10000);
                secondStarted.Dispose();
            }

            Expect(firstEntered, "the first writer never reached the gated critical section");
            Expect(secondCallStarted, "the second writer never started");
            Expect(!secondCompletedEarly, "the second writer completed instead of waiting for the first writer");
            Expect(!secondEnteredEarly, "the second writer entered the critical section before release");
            Expect(writersDrained, "the writers did not finish after the first writer was released");
            Expect(firstFailure == null, "the first gated writer failed: " + firstFailure);
            Expect(secondFailure == null, "the second serialized writer failed: " + secondFailure);
            Expect(secondPermissions.TemporaryWriteEntered.Wait(0), "the second writer never entered after release");
            Expect(SameBytes(File.ReadAllBytes(first.CredentialPath), Encoding.UTF8.GetBytes("second-credential")),
                "the serialized writers did not publish the second credential last");
            ExpectNoTemporaryFiles(first.MachineConfigRoot);
        }
    }

    private static void Kylin_WindowsExternalLockRejectsConcurrentWriter()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_WindowsExternalLockRejectsConcurrentWriter requires Windows sharing semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore first = new KylinPolicyStore(new FakePosixPermissions());
            KylinPolicyStore second = new KylinPolicyStore(new FakePosixPermissions());
            first.SavePolicy("before-lock");
            Directory.CreateDirectory(first.MachineDataRoot);
            FileStream held = new FileStream(first.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            try
            {
                held.Lock(0, 1);
                Exception writerFailure = null;
                Task writer = Task.Run(() =>
                {
                    try { second.SavePolicy("concurrent-write"); }
                    catch (Exception ex) { writerFailure = ex; }
                });
                bool completed = writer.Wait(2000);
                if (!completed)
                {
                    held.Dispose();
                    writer.Wait(2000);
                }
                Expect(completed, "the concurrent writer did not finish while the Windows external handle was held");
                Expect(writerFailure is IOException, "the Windows external-handle lock did not reject the writer");
                Expect(File.ReadAllText(first.PolicyPath, Encoding.UTF8) == "before-lock",
                    "a rejected concurrent writer changed the policy");
            }
            finally { held.Dispose(); }

            second.SavePolicy("after-lock");
            Expect(File.ReadAllText(first.PolicyPath, Encoding.UTF8) == "after-lock",
                "the Windows lock file was not usable after the external handle was released");
        }
    }

    private static void Kylin_PolicyStoreFailurePreservesCredential()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            byte[] original = Encoding.UTF8.GetBytes("original-test-credential");
            store.SaveCredential(original);
            permissions.FailNextTemporaryWrite = true;
            ExpectThrows<IOException>(() => store.SaveCredential(Encoding.UTF8.GetBytes("replacement-test-credential")),
                "an injected credential write failure was not propagated");
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), original),
                "a failed atomic replacement damaged the previous credential");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), Encoding.UTF8.GetBytes(CredentialSentinel)),
                "the store did not recover after the injected failure");
        }
    }

    private static void Kylin_WindowsReplaceFailurePreservesCredential()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_WindowsReplaceFailurePreservesCredential requires Windows replacement semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            byte[] original = Encoding.UTF8.GetBytes("original-credential-before-replace-failure");
            store.SaveCredential(original);
            int requestsBeforeFailure = permissions.Requests.Count;
            FileStream held = new FileStream(store.CredentialPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            try
            {
                Exception replaceFailure = ExpectThrows<Exception>(
                    () => store.SaveCredential(Encoding.UTF8.GetBytes("replacement-after-flush")),
                    "the locked destination did not fail at File.Move");
                Expect(replaceFailure is IOException || replaceFailure is UnauthorizedAccessException,
                    "File.Move failed with an unexpected exception: " + replaceFailure.GetType().Name);
                Expect(permissions.Requests.Count == requestsBeforeFailure + 2,
                    "replacement failed before both destination and temporary chmod requests completed");
                Expect(permissions.Requests[requestsBeforeFailure].Path == store.CredentialPath
                    && permissions.Requests[requestsBeforeFailure + 1].Path.EndsWith(".tmp", StringComparison.Ordinal),
                    "replacement did not proceed through temporary-file setup before File.Move");
                ExpectNoTemporaryFiles(store.MachineConfigRoot);
            }
            finally { held.Dispose(); }

            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), original),
                "File.Move failure damaged the original credential bytes");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), Encoding.UTF8.GetBytes(CredentialSentinel)),
                "the store did not recover after the File.Move failure");
        }
    }

    private static void Kylin_LogindUnresolvedDoesNotAdvanceGeneration()
    {
        KylinLoginSession active = LoginSession("7", 1000, 1001);
        FakeLoginSessionSource source = new FakeLoginSessionSource(active, null, KylinLoginSession.NoActiveSession);
        MemoryIdentityStore store = new MemoryIdentityStore();
        KylinIdentityTracker tracker = new KylinIdentityTracker(source, store);

        KylinIdentity first = tracker.ReadCurrent("PC-001", "PC-001", true);
        Expect(first.Resolved && first.IdentityGeneration == 1 && first.Username == "alice",
            "the resolved logind session did not establish the first identity");
        Expect(store.SaveCount == 1, "the first resolved identity was not persisted exactly once");

        KylinIdentity unresolved = tracker.ReadCurrent("PC-001", "pc-001", true);
        Expect(!unresolved.Resolved && unresolved.IdentityGeneration == first.IdentityGeneration
            && unresolved.Username == "alice" && unresolved.LoginSessionId == "7" && unresolved.LoginUid == 1001,
            "an unresolved read fabricated a logout or replaced the persisted identity");
        Expect(store.SaveCount == 1, "an unresolved read advanced or persisted identityGeneration");

        KylinIdentity loggedOut = tracker.ReadCurrent("PC-001", "pc-001", true);
        Expect(loggedOut.Resolved && loggedOut.IdentityGeneration == 2 && loggedOut.Username.Length == 0
            && loggedOut.LoginSessionId.Length == 0 && loggedOut.LoginUid == 0,
            "a proved empty logind session set did not produce the resolved no-active-user identity");
        Expect(store.SaveCount == 2, "the proved no-active-user transition was not persisted once");

        // Each unresolved sub-case gets its own factory so the direct source check
        // and the tracker check each consume fresh, unexhausted fakes.
        List<Func<LogindSessionSource>> failures = new List<Func<LogindSessionSource>>();
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(new LogindProcessResult { TimedOut = true, ExitCode = -1, StandardOutput = "" }),
            new FakeLoginUidReader(1001)));
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(new LogindProcessResult { ExitCode = 1, StandardOutput = "" }),
            new FakeLoginUidReader(1001)));
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(LogindOutput("malformed\n")), new FakeLoginUidReader(1001)));
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(LogindOutput("7 1000 alice seat0 tty1\n"),
                LogindOutput("Name=alice\nState=active\nLeader=4321\nType=tty\nClass=user\nSeat=seat0\nDisplay=\n")),
            new FakeLoginUidReader(1001)));
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(LogindOutput("7 1000 alice seat0 tty1\n"),
                new LogindProcessResult { ExitCode = 1, StandardOutput = "" }),
            new FakeLoginUidReader(1001)));
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(LogindOutput("7 1000 alice seat0 tty1\n"),
                LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4321\nType=x11\nClass=user\nSeat=seat0\nDisplay=:0\n")),
            new FakeLoginUidReader(1001) { Success = false }));
        failures.Add(() => new LogindSessionSource(
            new FakeLogindProcess(LogindOutput("7 1000 alice seat0 tty1\n"),
                LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4321\nType=x11\nClass=user\nSeat=seat0\nDisplay=:0\n")),
            new FakeLoginUidReader(uint.MaxValue)));

        for (int i = 0; i < failures.Count; i++)
        {
            Expect(failures[i]().ReadActiveSession() == null,
                "a timeout, missing field, enumeration failure, show failure, or loginuid failure was resolved at index " + i);
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore policies = new KylinPolicyStore(new FakePosixPermissions());
            KylinIdentityFileStore durable = new KylinIdentityFileStore(policies, new FakePosixPermissions());
            KylinIdentityTracker established = new KylinIdentityTracker(
                new FakeLoginSessionSource(LoginSession("7", 1000, 1001)), durable);
            Expect(established.ReadCurrent("PC-001", "pc-001", true).IdentityGeneration == 1,
                "the durable identity record was not established before the failure matrix");

            for (int i = 0; i < failures.Count; i++)
            {
                byte[] before = File.ReadAllBytes(durable.IdentityPath);
                KylinIdentity after = new KylinIdentityTracker(failures[i](), durable)
                    .ReadCurrent("PC-001", "pc-001", true);
                Expect(!after.Resolved && after.IdentityGeneration == 1 && after.Username == "alice"
                    && after.LoginSessionId == "7" && after.LoginUid == 1001,
                    "a logind failure advanced, replaced or fabricated the persisted identity at index " + i);
                Expect(SameBytes(File.ReadAllBytes(durable.IdentityPath), before),
                    "a logind failure at index " + i + " rewrote the durable identity record bytes");
            }
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore policies = new KylinPolicyStore(new FakePosixPermissions());
            KylinIdentityFileStore durable = new KylinIdentityFileStore(policies, new FakePosixPermissions());
            KylinIdentityTracker firstTracker = new KylinIdentityTracker(
                new FakeLoginSessionSource(KylinLoginSession.NoActiveSession), durable);
            KylinIdentity established = firstTracker.ReadCurrent("PC-001", "pc-001", true);
            Expect(established.IdentityGeneration == 1 && File.Exists(durable.IdentityPath),
                "the resolved identity did not reach the machine-data identity file");
            string beforeRestart = File.ReadAllText(durable.IdentityPath, Encoding.UTF8);
            KylinIdentityTracker restarted = new KylinIdentityTracker(
                new FakeLoginSessionSource(KylinLoginSession.NoActiveSession, null),
                new KylinIdentityFileStore(policies, new FakePosixPermissions()));
            KylinIdentity same = restarted.ReadCurrent("PC-001", "pc-001", true);
            KylinIdentity paused = restarted.ReadCurrent("PC-001", "pc-001", true);
            Expect(same.IdentityGeneration == 1 && !paused.Resolved && paused.IdentityGeneration == 1
                && File.ReadAllText(durable.IdentityPath, Encoding.UTF8) == beforeRestart,
                "restart/unresolved handling rewrote or lowered the durable identity");
        }
    }

    private static void Kylin_LogindPrefersGraphicalOverLexicographic()
    {
        FakeLogindProcess process = new FakeLogindProcess(
            LogindOutput("10 1000 ttyuser seat0 tty10\n7 1000 alice seat0 tty7\n"),
            LogindOutput("Name=ttyuser\nState=active\nActive=yes\nLeader=4310\nType=tty\nClass=user\nSeat=seat0\nDisplay=\n"),
            LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4307\nType=x11\nClass=user\nSeat=seat0\nDisplay=:0\n"));
        FakeLoginUidReader loginuids = new FakeLoginUidReader(1001);
        KylinLoginSession resolved = new LogindSessionSource(process, loginuids).ReadActiveSession();
        Expect(resolved != null && resolved.HasActiveSession && resolved.SessionId == "7"
            && resolved.Username == "alice" && resolved.LeaderPid == 4307
            && resolved.SessionType == "x11" && resolved.Seat == "seat0" && resolved.Display == ":0"
            && resolved.NoActiveReason == "",
            "the sole active x11 user session did not beat the lexicographically smaller tty session");
        Expect(loginuids.ProcessIds.Count == 1 && loginuids.ProcessIds[0] == 4307,
            "loginuid was read for a non-graphical or lexicographically selected session");
    }

    private static void Kylin_LogindOnlyNonGraphicalReturnsParsedNoActiveSession()
    {
        FakeLogindProcess process = new FakeLogindProcess(
            LogindOutput("10 1000 alice seat0 tty10\n11 1001 bob ssh\n"),
            LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4310\nType=tty\nClass=user\nSeat=seat0\nDisplay=\n"),
            LogindOutput("Name=bob\nState=active\nActive=yes\nLeader=4311\nType=tty\nClass=user\nSeat=\nDisplay=\n"));
        FakeLoginUidReader loginuids = new FakeLoginUidReader(1001);
        KylinLoginSession resolved = new LogindSessionSource(process, loginuids).ReadActiveSession();
        Expect(resolved != null && !resolved.HasActiveSession && resolved.NoActiveReason == ""
            && resolved.SessionType == "" && resolved.Seat == "" && resolved.Display == "",
            "active tty/ssh-only sessions did not produce a parsed no-active-session result");
        Expect(loginuids.ProcessIds.Count == 0,
            "a non-graphical-only enumeration unexpectedly read a loginuid");
    }

    private static void Kylin_LogindTwoGraphicalSessionsDegraded()
    {
        FakeLogindProcess process = new FakeLogindProcess(
            LogindOutput("10 1000 alice seat0 tty10\n7 1000 alice seat0 tty7\n"),
            LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4310\nType=x11\nClass=user\nSeat=seat0\nDisplay=:10\n"),
            LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4307\nType=x11\nClass=user\nSeat=seat0\nDisplay=:0\n"));
        FakeLoginUidReader loginuids = new FakeLoginUidReader(1001);
        KylinLoginSession resolved = new LogindSessionSource(process, loginuids).ReadActiveSession();
        Expect(resolved != null && !resolved.HasActiveSession
            && resolved.NoActiveReason == "multi-graphical-session",
            "concurrent graphical sessions did not degrade with the exact multi-graphical-session reason");
        Expect(loginuids.ProcessIds.Count == 0,
            "concurrent graphical sessions were resolved by enumeration or session-id order");
    }

    private static void Kylin_LogindWaylandOnlyDegraded()
    {
        FakeLogindProcess process = new FakeLogindProcess(
            LogindOutput("7 1000 alice seat0 tty7\n"),
            LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4307\nType=wayland\nClass=user\nSeat=seat0\nDisplay=\n"));
        FakeLoginUidReader loginuids = new FakeLoginUidReader(1001);
        KylinLoginSession resolved = new LogindSessionSource(process, loginuids).ReadActiveSession();
        Expect(resolved != null && !resolved.HasActiveSession
            && resolved.NoActiveReason == "wayland-session",
            "an active wayland-only session set did not degrade with the exact wayland-session reason");
        Expect(loginuids.ProcessIds.Count == 0,
            "a wayland-only enumeration unexpectedly read a loginuid");
    }

    private static void Kylin_LoginPageResolverReadsProcEnvironFallbackXauthority()
    {
        KylinLoginSession session = LoginSession("7", 1000, 1001);
        session.SessionType = "x11";
        session.Display = ":session-property-is-not-the-environ-source";

        int environPid = 0;
        int unexpectedHomeCalls = 0;
        KylinLoginPageResolver direct = new KylinLoginPageResolver(
            pid =>
            {
                environPid = pid;
                return Encoding.UTF8.GetBytes("DISPLAY=:7\0XAUTHORITY=/run/user/1000/xauth\0LANG=C\0");
            },
            uid =>
            {
                unexpectedHomeCalls++;
                return "/home/unexpected";
            });
        KylinLoginPage directPage = direct.Resolve(session);
        Expect(directPage.Resolved && directPage.Display == ":7"
            && directPage.XauthorityPath == "/run/user/1000/xauth" && directPage.FailureReason == ""
            && environPid == 4321 && unexpectedHomeCalls == 0,
            "the resolver did not use the selected leader's DISPLAY/XAUTHORITY environ values");

        uint fallbackUid = 0;
        KylinLoginPageResolver fallback = new KylinLoginPageResolver(
            pid => Encoding.UTF8.GetBytes("DISPLAY=:8\0LANG=C\0"),
            uid =>
            {
                fallbackUid = uid;
                return "/home/alice";
            });
        KylinLoginPage fallbackPage = fallback.Resolve(session);
        Expect(fallbackPage.Resolved && fallbackPage.Display == ":8"
            && fallbackPage.XauthorityPath == "/home/alice/.Xauthority"
            && fallbackPage.FailureReason == "" && fallbackUid == 1000,
            "a missing XAUTHORITY environ value did not fall back to the selected uid's home directory");

        KylinLoginPageResolver homeFailure = new KylinLoginPageResolver(
            pid => Encoding.UTF8.GetBytes("DISPLAY=:9\0"),
            uid => { throw new IOException("passwd lookup failed"); });
        KylinLoginPage failedPage = homeFailure.Resolve(session);
        Expect(!failedPage.Resolved && failedPage.FailureReason.Length != 0
            && failedPage.Display == "" && failedPage.XauthorityPath == "",
            "a failed XAUTHORITY environ lookup and home fallback was not a clean resolver failure");

        KylinLoginPageResolver environFailure = new KylinLoginPageResolver(
            pid => { throw new IOException("environ unreadable"); },
            uid => "/home/alice");
        KylinLoginPage unreadablePage = environFailure.Resolve(session);
        Expect(!unreadablePage.Resolved && unreadablePage.FailureReason.Length != 0
            && unreadablePage.Display == "" && unreadablePage.XauthorityPath == "",
            "an unreadable leader environ was not a clean resolver failure");
    }

    private static void Kylin_LoginUidIsNotWtsLuid()
    {
        FakeLogindProcess process = new FakeLogindProcess(
            LogindOutput("7 1000 alice seat0 tty1\n"),
            LogindOutput("Name=alice\nState=active\nActive=yes\nLeader=4321\nType=x11\nClass=user\nSeat=seat0\nDisplay=:0\n"));
        FakeLoginUidReader loginuids = new FakeLoginUidReader(1001);
        LogindSessionSource logind = new LogindSessionSource(process, loginuids);
        KylinLoginSession resolved = logind.ReadActiveSession();
        Expect(resolved != null && resolved.HasActiveSession && resolved.SessionId == "7"
            && resolved.Uid == 1000 && resolved.LoginUid == 1001 && resolved.LeaderPid == 4321,
            "the logind and /proc facts were not preserved independently");
        Expect(process.Commands.Count == 2
            && process.Commands[0].StartsWith("loginctl list-sessions ", StringComparison.Ordinal)
            && process.Commands[1].StartsWith("loginctl show-session 7 ", StringComparison.Ordinal),
            "logind discovery used a command other than read-only list-sessions/show-session");
        Expect(loginuids.ProcessIds.Count == 1 && loginuids.ProcessIds[0] == 4321,
            "loginuid was read from a process other than the selected logind leader");

        FakeLoginSessionSource source = new FakeLoginSessionSource(
            resolved, LoginSession("8", 1000, 1001), LoginSession("8", 1000, 1002));
        MemoryIdentityStore store = new MemoryIdentityStore();
        KylinIdentityTracker tracker = new KylinIdentityTracker(source, store);
        KylinIdentity first = tracker.ReadCurrent("PC-001", "pc-001", true);
        Expect(first.SessionId == 0 && first.LogonId == 0,
            "a logind session id or audit loginuid was exposed as a WTS session/LUID");
        Expect(first.LoginSessionId == "7" && first.LoginUid == 1001,
            "the native identity discarded the distinct logind/loginuid facts");
        KylinIdentity newLogindSession = tracker.ReadCurrent("PC-001", "pc-001", true);
        Expect(newLogindSession.IdentityGeneration == 2 && newLogindSession.SessionId == 0
            && newLogindSession.LogonId == 0 && newLogindSession.LoginSessionId == "8",
            "a logind session change did not advance the native fence without manufacturing a WTS LUID");
        KylinIdentity newLoginUid = tracker.ReadCurrent("PC-001", "pc-001", true);
        Expect(newLoginUid.IdentityGeneration == 3 && newLoginUid.LoginUid == 1002
            && newLoginUid.SessionId == 0 && newLoginUid.LogonId == 0,
            "an audit loginuid change did not advance the native fence independently");
    }

    private static void Kylin_WatchRequiresProvisionedCredentialAndValidIdentity()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SavePolicy("previous-user-policy");
            FakeLoginSessionSource source = new FakeLoginSessionSource(null, KylinLoginSession.NoActiveSession);
            MemoryIdentityStore identities = new MemoryIdentityStore();
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            KylinWatchClient client = WatchClient(store, source, identities, transports);

            KylinWatchStartResult missing = client.BeginWatch();
            Expect(missing.Status == KylinWatchStartStatus.CredentialRequired && missing.Attempt == null,
                "Watch entered v1 without a provisioned credential");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline && !File.Exists(store.CredentialPath),
                "missing credentials did not fail closed to SafeBaseline or created a default credential");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == ExpectedSafeBaseline,
                "missing credentials left a previous-user policy in the durable cache");
            Expect(transports.CreateCount == 0 && transports.Transport.Calls.Count == 0 && identities.SaveCount == 0,
                "missing credentials created a transport, request, or v1 identity baseline");

            store.SaveCredential(Encoding.UTF8.GetBytes("not-a-provisioned-watch-credential"));
            KylinWatchStartResult malformed = client.BeginWatch();
            Expect(malformed.Status == KylinWatchStartStatus.CredentialRequired && malformed.Attempt == null
                && store.LoadPolicy() == ExpectedSafeBaseline,
                "a malformed credential was accepted or did not force SafeBaseline");
            Expect(transports.CreateCount == 0 && transports.Transport.Calls.Count == 0 && identities.SaveCount == 0,
                "a malformed credential created a request or identity");

            SaveWatchTestCredential(store);
            KylinWatchStartResult unresolved = client.BeginWatch();
            Expect(unresolved.Status == KylinWatchStartStatus.IdentityUnresolved && unresolved.Attempt == null,
                "Watch sent a request while the logind identity was unresolved");
            Expect(transports.CreateCount == 0 && transports.Transport.Calls.Count == 0 && identities.SaveCount == 0,
                "an unresolved identity created a request or persisted a new identity");

            KylinWatchStartResult started = client.BeginWatch();
            Expect(started.Status == KylinWatchStartStatus.Started && started.Attempt != null,
                "a provisioned resolved no-active-user identity did not enter Watch");
            Expect(transports.CreateCount == 1 && transports.Transport.Calls.Count == 1,
                "the valid Watch gate did not create exactly one transport request");
            WatchV1TransportCall call = transports.Transport.Calls[0];
            Expect(call.DeviceId == "PC-001" && call.Hostname == "pc-001" && call.Username.Length == 0
                && call.SessionId == 0 && call.LogonId == 0 && call.IdentityGeneration == 1,
                "the first valid request manufactured credential, user, or WTS identity fields");
            client.Abort();
        }
    }

    private static void Kylin_WatchCanonicalRequestMatchesExistingProtocol()
    {
        byte[] secret = new byte[32];
        for (int i = 0; i < secret.Length; i++) secret[i] = (byte)i;
        WatchV1Request vector = new WatchV1Request
        {
            Method = "GET",
            Path = "/api/policy/watch",
            WatchVersion = 1,
            DeviceId = "PC-001",
            Hostname = "pc-001",
            Username = "",
            SessionId = 0,
            LogonId = 0,
            IdentityGeneration = 7,
            Tuple = new WatchV1Tuple
            {
                PolicyId = "pol-default-01",
                EffectiveRev = 41,
                EffectiveHash = "sha256:" + new string('a', 64)
            },
            TimeoutMs = 28000,
            ClientWatchId = "000102030405060708090a0b0c0d0e0f",
            RequestId = "101112131415161718191a1b1c1d1e1f",
            RequestSeq = 9,
            KeyId = "key-001",
            Timestamp = "2026-11-12T00:00:00.000Z",
            Nonce = "202122232425262728292a2b2c2d2e2f",
            Body = new byte[0]
        };
        string expectedCanonical = "NGREQ1\n" +
            "method=3:GET\npath=17:/api/policy/watch\nwatchVersion=1:1\n" +
            "deviceId=6:PC-001\nhostname=6:pc-001\nusername=0:\n" +
            "sessionId=1:0\nlogonId=1:0\nidentityGeneration=1:7\n" +
            "policyId=14:pol-default-01\neffectiveRev=2:41\n" +
            "effectiveHash=71:sha256:" + new string('a', 64) + "\n" +
            "timeoutMs=5:28000\n" +
            "clientWatchId=32:000102030405060708090a0b0c0d0e0f\n" +
            "requestId=32:101112131415161718191a1b1c1d1e1f\nrequestSeq=1:9\n" +
            "keyId=7:key-001\ntimestamp=24:2026-11-12T00:00:00.000Z\n" +
            "nonce=32:202122232425262728292a2b2c2d2e2f\n" +
            "bodySha256=64:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n";
        Expect(SameBytes(Encoding.UTF8.GetBytes(expectedCanonical), WatchV1Canonical.RequestBytes(vector)),
            "the existing Watch v1 canonical vector changed");
        Expect(Hex(Convert.FromBase64String(WatchV1Crypto.HmacBase64(secret, WatchV1Canonical.RequestBytes(vector))))
            == "6359cf7a342869a359c0f66bb376eab94b7985a5adc03112d14c23b2b198b4a3",
            "the existing Watch v1 HMAC vector changed");

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            // The durable cache's owning generation/content binding must match
            // NoActiveIdentity(7), otherwise the first BeginWatch would
            // (correctly) reset the tuple.
            KylinPolicyGenerationStore canonicalGenerations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            canonicalGenerations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeApmWire wire = new FakeApmWire();
            FixedWatchWallClock wall = new FixedWatchWallClock
            {
                Ms = WatchV1Timestamp.ParseUnixMs("2026-11-12T00:00:00.000Z")
            };
            KylinWatchTimeStore timeStore = new KylinWatchTimeStore(store, new FakePosixPermissions());
            timeStore.Save(new WatchV1TimeRecord { ServerTimeUnixMs = wall.Ms, OffsetMs = 0 });
            Expect(timeStore.Load() != null && timeStore.Load().ServerTimeUnixMs == wall.Ms,
                "the machine-data trusted-time record did not round trip");
            KylinApmTransportFactory apm = new KylinApmTransportFactory(timeStore, wire, wall,
                new WatchV1ProcessIdentity("000102030405060708090a0b0c0d0e0f"), new ZeroWatchUptimeClock());
            CapturingApmFactory transports = new CapturingApmFactory(apm);
            KylinWatchClient client = WatchClient(store,
                new FakeLoginSessionSource(KylinLoginSession.NoActiveSession), identities, transports, canonicalGenerations);
            KylinWatchStartResult started = client.BeginWatch();
            Expect(started.Status == KylinWatchStartStatus.Started && wire.Requests.Count == 1,
                "the production APM path did not issue exactly one fake-wire Watch request");

            WatchV1Correlation correlation = transports.LastTransport.Correlation;
            WatchV1Request actual = new WatchV1Request
            {
                Method = "GET",
                Path = "/api/policy/watch",
                WatchVersion = 1,
                DeviceId = "PC-001",
                Hostname = "pc-001",
                Username = "",
                SessionId = 0,
                LogonId = 0,
                IdentityGeneration = 7,
                Tuple = vector.Tuple,
                TimeoutMs = 28000,
                ClientWatchId = correlation.ClientWatchId,
                RequestId = correlation.RequestId,
                RequestSeq = correlation.RequestSeq,
                KeyId = "key-001",
                Timestamp = "2026-11-12T00:00:00.000Z",
                Nonce = correlation.Nonce,
                Body = new byte[0]
            };
            string expectedSignature = WatchV1Crypto.HmacBase64(secret, WatchV1Canonical.RequestBytes(actual));
            Expect(wire.Requests[0].Headers["X-NetGuard-Signature"] == expectedSignature,
                "the Kylin APM request did not use the existing Watch canonical/HMAC construction");
            Expect(wire.Urls[0].Contains("identityGeneration=7") && wire.Urls[0].Contains("sessionId=0")
                && wire.Urls[0].Contains("logonId=0") && !wire.Urls[0].Contains("loginUid"),
                "the request URL changed the v1 identity shape or exposed loginuid as WTS data");
            Expect(identities.SaveCount == 0, "a restart with the same resolved identity advanced its generation");
            client.Abort();
        }
    }

    private static void Kylin_WatchRetryKeepsSingleInFlightRequest()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            byte[] canonicalBytes = File.ReadAllBytes(store.PolicyPath);
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            ScriptedWatchTransport transport = transports.Transport;
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            Expect(client.BeginWatch().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 1,
                "the first retry fixture request did not start");
            Expect(transport.Calls[0].IdentityGeneration == 7,
                "the first request did not carry the persisted identity generation");
            ExpectTuple(transport.Calls[0].AppliedTuple, CanonicalTuple(), "the first request tuple");
            Expect(client.Retry().Status == KylinWatchStartStatus.AlreadyInFlight && transport.Calls.Count == 1,
                "retry opened an overlapping request");
            transport.Fire(0, WatchV1CompletionKind.Timeout);
            Expect(!client.InFlight && transport.Calls.Count == 1,
                "timeout completion opened an implicit overlapping retry");
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "the timeout completion changed the durable policy bytes");
            Expect(identities.SaveCount == 0, "the timeout completion persisted an identity change");

            Expect(client.Retry().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 2,
                "retry after timeout did not start exactly one replacement");
            Expect(transport.Calls[1].IdentityGeneration == 7,
                "retry after timeout changed the identity generation");
            ExpectTuple(transport.Calls[1].AppliedTuple, CanonicalTuple(), "the retry-after-timeout tuple");

            WatchV1ValidatedResponse stale = new WatchV1ValidatedResponse
            {
                Status = 200,
                Tuple = new WatchV1Tuple
                {
                    PolicyId = "pol-stale",
                    EffectiveRev = 42,
                    EffectiveHash = "sha256:" + new string('b', 64)
                },
                Kv = "effective_policy_id=pol-stale\neffective_rev=42\n"
            };
            transport.Fire(0, WatchV1CompletionKind.ValidResponse, stale);
            Expect(client.InFlight && transport.Calls.Count == 2 && identities.SaveCount == 0
                && SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "an old completion opened a request, advanced identity, or changed current policy bytes");

            client.Abort();
            Expect(!client.InFlight && transport.AbortCount == 1 && transport.Calls.Count == 2,
                "abort did not retire the current operation");
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "abort changed the durable policy bytes");
            Expect(client.Retry().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 3,
                "retry after abort did not start exactly one replacement");
            Expect(transport.Calls[2].IdentityGeneration == 7,
                "retry after abort changed the identity generation");
            ExpectTuple(transport.Calls[2].AppliedTuple, CanonicalTuple(), "the retry-after-abort tuple");
            transport.Fire(1, WatchV1CompletionKind.Aborted);
            Expect(client.InFlight && transport.Calls.Count == 3
                && SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "an aborted old callback retired or replaced the current request, or changed policy bytes");
            transport.Fire(2, WatchV1CompletionKind.Timeout);
            Expect(!client.InFlight && transport.Calls.Count == 3
                && SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "the current timeout did not leave exactly zero requests before retry, or changed policy bytes");
            Expect(client.Retry().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 4,
                "the final bounded retry did not start one request");
            Expect(transport.Calls[3].IdentityGeneration == 7,
                "the final retry changed the identity generation");
            ExpectTuple(transport.Calls[3].AppliedTuple, CanonicalTuple(), "the final retry tuple");
            Expect(transport.MaxActive == 1 && transport.ActiveCount == 1,
                "retry/timeout/abort allowed more than one fake transport request in flight");
            Expect(identities.SaveCount == 0 && source.ReadCount == 4,
                "callbacks or suppressed retries unexpectedly resolved or advanced identity");
            KylinPolicyGenerationRecord retryMarker = generations.Load();
            Expect(retryMarker.IdentityGeneration == 7
                && retryMarker.PolicyDigest == KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()),
                "a stale, timeout or abort stage moved the durable policy generation/content binding");
            client.Abort();
        }
    }

    private static void Kylin_PolicyGenerationStoreStrictLoadAndAtomicSave()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, permissions);
            Directory.CreateDirectory(store.MachineDataRoot);

            string hex64 = new string('a', 64);
            string otherHex64 = new string('0', 64);
            string[] invalid = new string[]
            {
                "",
                "not-json",
                "7",
                "{\"identityGeneration\":7}",
                "{\"policyDigest\":\"" + hex64 + "\"}",
                "{\"identityGeneration\":\"7\",\"policyDigest\":\"" + hex64 + "\"}",
                "{\"identityGeneration\":-1,\"policyDigest\":\"" + hex64 + "\"}",
                "{\"identityGeneration\":7.5,\"policyDigest\":\"" + hex64 + "\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + hex64.ToUpper(CultureInfo.InvariantCulture) + "\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + new string('a', 63) + "\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + new string('a', 65) + "\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + new string('g', 64) + "\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + hex64 + "\"x\"}",
                "{\"identityGeneration\":7,\"policyDigest\":" + hex64 + "}",
                "{\"identityGeneration\":7,\"policyDigest\":\"\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + hex64 + "\",\"identityGeneration\":8}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + hex64 + "\",\"policyDigest\":\"" + otherHex64 + "\"}",
                "{\"identityGeneration\":7,\"policyDigest\":\"" + hex64 + "\",\"extra\":1}",
                "{\"generation\":7,\"policyDigest\":\"" + hex64 + "\"}",
                "[7]",
                "null"
            };
            for (int i = 0; i < invalid.Length; i++)
            {
                File.WriteAllText(generations.GenerationPath, invalid[i], Encoding.UTF8);
                KylinPolicyGenerationRecord loaded = generations.Load();
                Expect(loaded.IdentityGeneration == 0 && loaded.PolicyDigest.Length == 0,
                    "an invalid policy-generation marker was trusted at fixture index " + i);
            }
            File.WriteAllBytes(generations.GenerationPath, new byte[257]);
            Expect(generations.Load().IdentityGeneration == 0 && generations.Load().PolicyDigest.Length == 0,
                "an oversized policy-generation marker was trusted");
            File.WriteAllBytes(generations.GenerationPath, new byte[] { 0xff, 0xfe, 0x7b });
            Expect(generations.Load().IdentityGeneration == 0 && generations.Load().PolicyDigest.Length == 0,
                "invalid UTF-8 in the policy-generation marker was trusted");

            // The digest is the standard SHA-256 over the exact strict no-BOM
            // UTF-8 bytes the policy store writes (a fixed reference vector plus
            // the real bytes SavePolicy produced on disk).
            Expect(KylinPolicyGenerationStore.ComputePolicyDigest("abc")
                == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "the policy digest was not the standard SHA-256 of the strict UTF-8 bytes");
            store.SavePolicy(KylinPolicyStore.SafeBaseline);
            byte[] baselineBytes = File.ReadAllBytes(store.PolicyPath);
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                Expect(KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline)
                    == BitConverter.ToString(sha.ComputeHash(baselineBytes)).Replace("-", "").ToLowerInvariant(),
                    "the policy digest did not match the exact bytes KylinPolicyStore writes");
            }

            ExpectThrows<ArgumentOutOfRangeException>(() => generations.Save(-1, hex64),
                "a negative policy-generation marker was accepted");
            ExpectThrows<ArgumentNullException>(() => generations.Save(12, null),
                "a null policy digest was accepted");
            ExpectThrows<ArgumentException>(() => generations.Save(12, "not-a-digest"),
                "a malformed policy digest was accepted");
            ExpectThrows<ArgumentException>(() => generations.Save(12, hex64.ToUpper(CultureInfo.InvariantCulture)),
                "an uppercase policy digest was accepted");
            generations.Save(12, hex64);
            KylinPolicyGenerationRecord roundTrip = generations.Load();
            Expect(roundTrip.IdentityGeneration == 12 && roundTrip.PolicyDigest == hex64,
                "a valid policy-generation marker did not round trip");
            Expect(File.ReadAllText(generations.GenerationPath, Encoding.UTF8)
                == "{\"identityGeneration\":12,\"policyDigest\":\"" + hex64 + "\"}",
                "the policy-generation marker did not persist the exact two-record bytes");
            ExpectNoTemporaryFiles(store.MachineDataRoot);
            bool temporaryModeRequested = false;
            bool publishedModeRequested = false;
            for (int i = 0; i < permissions.Requests.Count; i++)
            {
                Expect(permissions.Requests[i].Mode == KylinPolicyStore.CredentialMode,
                    "a policy-generation write requested a mode other than 0600");
                if (permissions.Requests[i].Path == generations.GenerationPath) publishedModeRequested = true;
                if (permissions.Requests[i].Path.EndsWith(".tmp", StringComparison.Ordinal)) temporaryModeRequested = true;
            }
            Expect(temporaryModeRequested,
                "the pre-publication temporary marker did not request 0600");
            Expect(publishedModeRequested,
                "the published policy-generation marker did not request 0600");

            generations.Save(KylinPolicyGenerationStore.Unowned, hex64);
            KylinPolicyGenerationRecord unowned = generations.Load();
            Expect(unowned.IdentityGeneration == 0 && unowned.PolicyDigest == hex64,
                "the unowned marker value did not load back as generation 0 with its content binding");
            Expect(File.Exists(generations.GenerationPath),
                "the unowned marker value was persisted by deleting the record");
        }

        // Windows atomic-failure coverage: hold the published marker open so the
        // replacement reaches File.Move and fails; the old raw bytes must survive
        // and the temporary file must be cleaned up. The success path having no
        // tmp leftover does not prove this by itself.
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin policy-generation marker replace-failure coverage requires Windows replacement semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, permissions);
            string oldDigest = KylinPolicyGenerationStore.ComputePolicyDigest("old-policy");
            string newDigest = KylinPolicyGenerationStore.ComputePolicyDigest("new-policy");
            generations.Save(3, oldDigest);
            byte[] oldMarker = File.ReadAllBytes(generations.GenerationPath);
            int requestsBeforeFailure = permissions.Requests.Count;
            using (FileStream held = new FileStream(
                generations.GenerationPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Exception replaceFailure = ExpectThrows<Exception>(
                    () => generations.Save(9, newDigest),
                    "the locked marker did not fail at the replacement");
                Expect(replaceFailure is IOException || replaceFailure is UnauthorizedAccessException,
                    "the marker replacement failed with an unexpected exception: " + replaceFailure.GetType().Name);
                Expect(permissions.Requests.Count == requestsBeforeFailure + 1,
                    "the marker replacement failed before the temporary-file mode request completed");
                Expect(permissions.Requests[requestsBeforeFailure].Path.EndsWith(".tmp", StringComparison.Ordinal),
                    "the marker replacement did not proceed through temporary-file setup before File.Move");
                Expect(SameBytes(ReadBytesThrough(held), oldMarker),
                    "a failed marker replacement damaged the previous marker bytes");
                ExpectNoTemporaryFiles(store.MachineDataRoot);
            }
            generations.Save(9, newDigest);
            KylinPolicyGenerationRecord recovered = generations.Load();
            Expect(recovered.IdentityGeneration == 9 && recovered.PolicyDigest == newDigest,
                "the marker store did not recover after the replacement failure");
            ExpectNoTemporaryFiles(store.MachineDataRoot);
        }
    }

    private static void Kylin_WatchStaleNotCurrentCompletionNeverPersists()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            byte[] canonicalBytes = File.ReadAllBytes(store.PolicyPath);
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            ScriptedWatchTransport transport = transports.Transport;
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            int callbacks = 0;
            Expect(client.BeginWatch(completion => { lock (transport) { callbacks++; } }).Status
                == KylinWatchStartStatus.Started && transport.Calls.Count == 1,
                "the stale-completion fixture request did not start");
            Expect(transport.Calls[0].IdentityGeneration == 7 && client.InFlight,
                "the fixture did not begin a tracked request for the current identity");

            // The shared transport's total-timeout raced a late signed 200: the
            // response wins the terminal CAS and is delivered with IsCurrent == false
            // while the operation is still tracked.
            WatchV1ValidatedResponse late = new WatchV1ValidatedResponse
            {
                Status = 200,
                Tuple = new WatchV1Tuple
                {
                    PolicyId = "pol-late-after-timeout",
                    EffectiveRev = 77,
                    EffectiveHash = "sha256:" + new string('d', 64)
                },
                Kv = "template={username}\neffective_policy_id=pol-late-after-timeout\n"
                    + "effective_rev=77\neffective_hash=sha256:" + new string('d', 64) + "\n"
            };
            transport.FireNotCurrent(0, WatchV1CompletionKind.ValidResponse, late);
            Expect(!client.InFlight, "a tracked-but-not-current completion did not retire the operation");
            Expect(callbacks == 1, "a tracked-but-not-current completion skipped its callback");
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "a tracked-but-not-current signed 200 changed the durable policy bytes");
            KylinPolicyGenerationRecord lateMarker = generations.Load();
            Expect(lateMarker.IdentityGeneration == 7
                && lateMarker.PolicyDigest == KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText())
                && identities.SaveCount == 0,
                "a tracked-but-not-current signed 200 moved the generation/content binding or identity");

            Expect(client.Retry(completion => { lock (transport) { callbacks++; } }).Status
                == KylinWatchStartStatus.Started && transport.Calls.Count == 2,
                "retry after the stale completion did not start exactly one request");
            Expect(transport.Calls[1].IdentityGeneration == 7,
                "retry after the stale completion changed the identity generation");
            ExpectTuple(transport.Calls[1].AppliedTuple, CanonicalTuple(),
                "the tuple after a stale completion");

            // A stale device_revoked must not write the SafeBaseline either.
            WatchV1ValidatedResponse revoked = new WatchV1ValidatedResponse { Status = 401, ErrorCode = "device_revoked" };
            transport.FireNotCurrent(1, WatchV1CompletionKind.ValidResponse, revoked);
            Expect(!client.InFlight && callbacks == 2,
                "a tracked-but-not-current device_revoked did not retire the operation with its callback");
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), canonicalBytes),
                "a tracked-but-not-current device_revoked wrote the SafeBaseline");
            KylinPolicyGenerationRecord revokedMarker = generations.Load();
            Expect(revokedMarker.IdentityGeneration == 7,
                "a tracked-but-not-current device_revoked moved the generation binding");

            Expect(client.Retry().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 3,
                "retry after the stale device_revoked did not start exactly one request");
            Expect(transport.Calls[2].IdentityGeneration == 7,
                "retry after the stale device_revoked changed the identity generation");
            ExpectTuple(transport.Calls[2].AppliedTuple, CanonicalTuple(),
                "the tuple after a stale device_revoked");
            client.Abort();
        }
    }

    private static void Kylin_WatchRestartIdentityChangeResetsPolicyCache()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            SaveWatchTestCredential(store);

            // Process 1 (alice): watch, then a signed 200 persists her policy at generation 1.
            FakeLoginSessionSource aliceSource = new FakeLoginSessionSource(LoginSession("7", 1000, 1001, "alice"));
            ScriptedWatchTransportFactory aliceTransports = new ScriptedWatchTransportFactory();
            KylinWatchClient aliceClient = WatchClient(store, aliceSource,
                new KylinIdentityFileStore(store, new FakePosixPermissions()), aliceTransports, generations);
            Expect(aliceClient.BeginWatch().Status == KylinWatchStartStatus.Started,
                "the alice fixture request did not start");
            Expect(aliceTransports.Transport.Calls[0].IdentityGeneration == 1
                && aliceTransports.Transport.Calls[0].AppliedTuple.PolicyId.Length == 0,
                "the first alice request did not use generation 1 with the empty tuple");
            WatchV1ValidatedResponse alicePolicy = new WatchV1ValidatedResponse
            {
                Status = 200,
                Tuple = new WatchV1Tuple
                {
                    PolicyId = "pol-alice-01",
                    EffectiveRev = 5,
                    EffectiveHash = "sha256:" + new string('c', 64)
                },
                Kv = "template={username:alice}\neffective_policy_id=pol-alice-01\n"
                    + "effective_rev=5\neffective_hash=sha256:" + new string('c', 64) + "\n"
            };
            aliceTransports.Transport.Fire(0, WatchV1CompletionKind.ValidResponse, alicePolicy);
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), Encoding.UTF8.GetBytes(alicePolicy.Kv)),
                "the signed 200 for alice did not persist her policy bytes");
            KylinPolicyGenerationRecord aliceMarker = generations.Load();
            Expect(aliceMarker.IdentityGeneration == 1
                && aliceMarker.PolicyDigest == KylinPolicyGenerationStore.ComputePolicyDigest(alicePolicy.Kv)
                && !aliceClient.InFlight,
                "the signed 200 for alice did not bind her policy content to generation 1");
            KylinIdentity persistedAlice = new KylinIdentityFileStore(store, new FakePosixPermissions()).Load();
            Expect(persistedAlice.IdentityGeneration == 1 && persistedAlice.Username == "alice",
                "the alice identity record was not durable");

            // Process 2 (bob) over the same real identity/policy/generation stores.
            FakeLoginSessionSource bobSource = new FakeLoginSessionSource(LoginSession("8", 1001, 1002, "bob"));
            ScriptedWatchTransportFactory bobTransports = new ScriptedWatchTransportFactory();
            KylinWatchClient bobClient = WatchClient(store, bobSource,
                new KylinIdentityFileStore(store, new FakePosixPermissions()), bobTransports, generations);
            Expect(bobClient.BeginWatch().Status == KylinWatchStartStatus.Started,
                "the bob fixture request did not start");
            // Before any server response: alice's policy must be gone.
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath),
                Encoding.UTF8.GetBytes(KylinPolicyStore.SafeBaseline)),
                "the first BeginWatch after the alice-to-bob restart left alice's policy bytes");
            WatchV1TransportCall bobCall = bobTransports.Transport.Calls[0];
            Expect(bobCall.IdentityGeneration == 2,
                "the restart with bob did not advance to generation 2 (alice's was 1)");
            Expect(bobCall.AppliedTuple.PolicyId.Length == 0 && bobCall.AppliedTuple.EffectiveRev == 0
                && bobCall.AppliedTuple.EffectiveHash.Length == 0,
                "the restart with bob re-offered the previous generation's applied tuple");
            Expect(generations.Load().IdentityGeneration == 2,
                "the baseline after the restart was not bound to bob's generation");
            Expect(generations.Load().PolicyDigest
                == KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline),
                "the baseline after the restart was not bound to its exact content");
            KylinIdentity persistedBob = new KylinIdentityFileStore(store, new FakePosixPermissions()).Load();
            Expect(persistedBob.IdentityGeneration == 2 && persistedBob.Username == "bob",
                "the bob identity record was not durable at generation 2");

            // A signed 200 for bob rebinds the cache to generation 2.
            WatchV1ValidatedResponse bobPolicy = new WatchV1ValidatedResponse
            {
                Status = 200,
                Tuple = new WatchV1Tuple
                {
                    PolicyId = "pol-bob-01",
                    EffectiveRev = 3,
                    EffectiveHash = "sha256:" + new string('e', 64)
                },
                Kv = "template={username:bob}\neffective_policy_id=pol-bob-01\n"
                    + "effective_rev=3\neffective_hash=sha256:" + new string('e', 64) + "\n"
            };
            bobTransports.Transport.Fire(0, WatchV1CompletionKind.ValidResponse, bobPolicy);
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), Encoding.UTF8.GetBytes(bobPolicy.Kv)),
                "the signed 200 for bob did not persist his policy bytes");
            KylinPolicyGenerationRecord bobMarker = generations.Load();
            Expect(bobMarker.IdentityGeneration == 2
                && bobMarker.PolicyDigest == KylinPolicyGenerationStore.ComputePolicyDigest(bobPolicy.Kv),
                "the signed 200 for bob did not bind his policy content to generation 2");
            bobClient.Abort();
        }
    }

    private static void Kylin_WatchCredentialScrubFailureRequiresCleanBaseline()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_WatchCredentialScrubFailureRequiresCleanBaseline requires Windows replacement semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            byte[] canonicalBytes = File.ReadAllBytes(store.PolicyPath);
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            // Remove the credential while policy.cache is held open: the SafeBaseline
            // scrub must fail (the open handle denies replacement), and the stale
            // tuple must not be trusted afterwards. Bytes are read through the held
            // stream because any fresh open conflicts with the write access.
            FileStream held = new FileStream(store.PolicyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
            try
            {
                File.Delete(store.CredentialPath);
                KylinWatchStartResult missing = client.BeginWatch();
                Expect(missing.Status == KylinWatchStartStatus.CredentialRequired && missing.Attempt == null,
                    "a missing credential did not fail closed with CredentialRequired");
                Expect(SameBytes(ReadBytesThrough(held), canonicalBytes),
                    "the failed scrub damaged the previous-user policy bytes");
                Expect(transports.CreateCount == 0 && transports.Transport.Calls.Count == 0,
                    "the missing-credential path created a transport or request");
                // The scrub attempts the unowned marker BEFORE the baseline, so
                // even this impossible-baseline state leaves a marker bound to no
                // identity: no reader, in this or any other process, can trust
                // the leftover policy bytes after a restart.
                Expect(generations.Load().IdentityGeneration == KylinPolicyGenerationStore.Unowned,
                    "the failed scrub left the marker bound to the previous identity");

                // Re-provision while the policy write is still impossible: the begin
                // must not send a request that carries the untrusted tuple.
                SaveWatchTestCredential(store);
                KylinWatchStartResult blocked = client.BeginWatch();
                Expect(blocked.Status == KylinWatchStartStatus.TransportUnavailable && blocked.Attempt == null,
                    "a begin with an untrusted cache and a failing scrub was not failed closed");
                Expect(transports.CreateCount == 0 && transports.Transport.Calls.Count == 0,
                    "a begin with an untrusted cache created a transport or request");
            }
            finally { held.Dispose(); }

            // Once the write is possible again, the first valid begin must prove the
            // SafeBaseline + generation-marker persistence before requesting anything.
            KylinWatchStartResult started = client.Retry();
            Expect(started.Status == KylinWatchStartStatus.Started && started.Attempt != null,
                "the first valid begin after a failed scrub did not start");
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath),
                Encoding.UTF8.GetBytes(KylinPolicyStore.SafeBaseline)),
                "the first valid begin after a failed scrub did not rewrite SafeBaseline bytes");
            KylinPolicyGenerationRecord scrubbedMarker = generations.Load();
            Expect(scrubbedMarker.IdentityGeneration == 7
                && scrubbedMarker.PolicyDigest
                    == KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline),
                "the first valid begin after a failed scrub did not rebind the marker to the current generation/content");
            Expect(transports.Transport.Calls.Count == 1, "the scrubbed begin issued more than one request");
            WatchV1Tuple applied = transports.Transport.Calls[0].AppliedTuple;
            Expect(applied.PolicyId.Length == 0 && applied.EffectiveRev == 0 && applied.EffectiveHash.Length == 0,
                "the first valid begin after a failed scrub re-offered the previous-user tuple");
            client.Abort();
        }
    }

    // The RED form of this regression ran against the old one-field marker
    // design: the marker only named identityGeneration, so a policy.cache
    // replaced by another writer (cross-process interleaving of the two
    // independent atomic writes) without a marker update was still trusted.
    // The GREEN form additionally seeds the fixed design's interleaved final
    // state: a marker published for the current generation bound to the
    // SafeBaseline its writer wrote, with the policy bytes then replaced by a
    // late old-generation completion - the pair must still fail closed.
    private static void Kylin_WatchCrossProcessPolicyPoisonFailsClosed()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            SaveWatchTestCredential(store);
            string alicePolicy = "template={username:alice}\neffective_policy_id=pol-alice-01\n"
                + "effective_rev=5\neffective_hash=sha256:" + new string('c', 64) + "\n";
            store.SavePolicy(alicePolicy);
            Directory.CreateDirectory(store.MachineDataRoot);
            File.WriteAllText(generations.GenerationPath, "{\"identityGeneration\":7}", Encoding.UTF8);

            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            KylinWatchStartResult started = client.BeginWatch();
            Expect(started.Status == KylinWatchStartStatus.Started && transports.Transport.Calls.Count == 1,
                "the poisoned-cache fixture request did not start");
            WatchV1TransportCall call = transports.Transport.Calls[0];
            Expect(call.IdentityGeneration == 7,
                "the poisoned-cache request changed the identity generation");
            Expect(call.AppliedTuple.PolicyId.Length == 0 && call.AppliedTuple.EffectiveRev == 0
                && call.AppliedTuple.EffectiveHash.Length == 0,
                "BeginWatch trusted a previous-generation policy behind a current-generation marker");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == KylinPolicyStore.SafeBaseline,
                "BeginWatch left a previous-generation policy in the durable cache behind a matching marker");
            KylinPolicyGenerationRecord resetMarker = generations.Load();
            Expect(resetMarker.IdentityGeneration == 7
                && resetMarker.PolicyDigest
                    == KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline),
                "BeginWatch did not rebind the marker to the current generation and baseline content");

            // The fixed design's interleaved final state: the marker for this
            // generation was published bound to the SafeBaseline its writer
            // wrote, then a late old-generation completion replaced the policy
            // bytes without updating the marker. The digest mismatch must fail
            // closed exactly like the generation mismatch above.
            transports.Transport.Fire(0, WatchV1CompletionKind.Timeout);
            store.SavePolicy(alicePolicy);
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline));
            KylinWatchStartResult second = client.Retry();
            Expect(second.Status == KylinWatchStartStatus.Started && transports.Transport.Calls.Count == 2,
                "the interleaved-state retry did not start exactly one replacement");
            WatchV1TransportCall secondCall = transports.Transport.Calls[1];
            Expect(secondCall.IdentityGeneration == 7,
                "the interleaved-state retry changed the identity generation");
            Expect(secondCall.AppliedTuple.PolicyId.Length == 0 && secondCall.AppliedTuple.EffectiveRev == 0
                && secondCall.AppliedTuple.EffectiveHash.Length == 0,
                "BeginWatch trusted a current-generation marker over a different generation's policy content");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == KylinPolicyStore.SafeBaseline,
                "the interleaved-state retry left a previous generation's policy bytes in the durable cache");
            client.Abort();
        }
    }

    private static void Kylin_WatchSigned200MarkerFailureRequiresCleanBaseline()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            FakePosixPermissions generationPermissions = new FakePosixPermissions();
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, generationPermissions);
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            byte[] markerBefore = File.ReadAllBytes(generations.GenerationPath);
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            ScriptedWatchTransport transport = transports.Transport;
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            Expect(client.BeginWatch().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 1,
                "the marker-failure fixture request did not start");
            ExpectTuple(transport.Calls[0].AppliedTuple, CanonicalTuple(), "the marker-failure fixture first tuple");

            string revision42 = "template={username}\neffective_policy_id=pol-next-42\n"
                + "effective_rev=42\neffective_hash=sha256:" + new string('b', 64) + "\n";
            generationPermissions.FailNextTemporaryWrite = true;
            WatchV1ValidatedResponse signed = new WatchV1ValidatedResponse
            {
                Status = 200,
                Tuple = new WatchV1Tuple
                {
                    PolicyId = "pol-next-42",
                    EffectiveRev = 42,
                    EffectiveHash = "sha256:" + new string('b', 64)
                },
                Kv = revision42
            };
            transport.Fire(0, WatchV1CompletionKind.ValidResponse, signed);
            Expect(!client.InFlight, "the failed-marker completion did not retire the operation");
            Expect(SameBytes(File.ReadAllBytes(store.PolicyPath), Encoding.UTF8.GetBytes(revision42)),
                "the signed 200 policy bytes did not land before the marker failure");
            Expect(SameBytes(File.ReadAllBytes(generations.GenerationPath), markerBefore),
                "the failed marker write damaged the previous marker bytes");

            KylinWatchStartResult recovered = client.Retry();
            Expect(recovered.Status == KylinWatchStartStatus.Started && transport.Calls.Count == 2,
                "the retry after a failed marker write did not start one replacement");
            WatchV1TransportCall retryCall = transport.Calls[1];
            Expect(retryCall.IdentityGeneration == 7,
                "the retry after a failed marker write changed the identity generation");
            Expect(retryCall.AppliedTuple.PolicyId.Length == 0 && retryCall.AppliedTuple.EffectiveRev == 0
                && retryCall.AppliedTuple.EffectiveHash.Length == 0,
                "the retry after a failed marker write carried the pre-failure tuple");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == KylinPolicyStore.SafeBaseline,
                "the retry after a failed marker write did not restore the SafeBaseline");
            KylinPolicyGenerationRecord recoveredMarker = generations.Load();
            Expect(recoveredMarker.IdentityGeneration == 7
                && recoveredMarker.PolicyDigest
                    == KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline),
                "the recovery after a failed marker write did not rebind the marker to the baseline content");

            // A recovery that fails again must fail closed with zero new
            // transport calls: the durable policy is re-poisoned (an
            // interleaved writer) and the marker write fails once more.
            transport.Fire(1, WatchV1CompletionKind.Timeout);
            int createCountBeforeBlockedRecovery = transports.CreateCount;
            generationPermissions.FailNextTemporaryWrite = true;
            store.SavePolicy(revision42);
            KylinWatchStartResult blocked = client.Retry();
            Expect(blocked.Status == KylinWatchStartStatus.TransportUnavailable && blocked.Attempt == null,
                "a recovery whose marker write fails was not failed closed");
            Expect(transport.Calls.Count == 2 && transports.CreateCount == createCountBeforeBlockedRecovery,
                "a failed recovery issued a new transport call");

            KylinWatchStartResult secondRecovery = client.Retry();
            Expect(secondRecovery.Status == KylinWatchStartStatus.Started && transport.Calls.Count == 3,
                "the retry after a failed recovery did not start one replacement");
            WatchV1TransportCall secondRecoveryCall = transport.Calls[2];
            Expect(secondRecoveryCall.IdentityGeneration == 7,
                "the retry after a failed recovery changed the identity generation");
            Expect(secondRecoveryCall.AppliedTuple.PolicyId.Length == 0 && secondRecoveryCall.AppliedTuple.EffectiveRev == 0
                && secondRecoveryCall.AppliedTuple.EffectiveHash.Length == 0,
                "the retry after a failed recovery carried a pre-failure tuple");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == KylinPolicyStore.SafeBaseline,
                "the retry after a failed recovery did not restore the SafeBaseline");
            client.Abort();
        }
    }

    private static void Kylin_WatchDeviceRevokedMarkerFailureRequiresCleanBaseline()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            FakePosixPermissions generationPermissions = new FakePosixPermissions();
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, generationPermissions);
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            byte[] markerBefore = File.ReadAllBytes(generations.GenerationPath);
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            ScriptedWatchTransport transport = transports.Transport;
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            Expect(client.BeginWatch().Status == KylinWatchStartStatus.Started && transport.Calls.Count == 1,
                "the revoked marker-failure fixture request did not start");
            ExpectTuple(transport.Calls[0].AppliedTuple, CanonicalTuple(), "the revoked marker-failure fixture tuple");

            generationPermissions.FailNextTemporaryWrite = true;
            WatchV1ValidatedResponse revoked = new WatchV1ValidatedResponse { Status = 401, ErrorCode = "device_revoked" };
            transport.Fire(0, WatchV1CompletionKind.ValidResponse, revoked);
            Expect(!client.InFlight, "the failed-marker revoked completion did not retire the operation");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == KylinPolicyStore.SafeBaseline,
                "the revoked SafeBaseline bytes did not land before the marker failure");
            Expect(SameBytes(File.ReadAllBytes(generations.GenerationPath), markerBefore),
                "the failed marker write damaged the previous marker bytes");

            KylinWatchStartResult recovered = client.Retry();
            Expect(recovered.Status == KylinWatchStartStatus.Started && transport.Calls.Count == 2,
                "the retry after a failed revoked marker write did not start one replacement");
            WatchV1TransportCall retryCall = transport.Calls[1];
            Expect(retryCall.IdentityGeneration == 7,
                "the retry after a failed revoked marker write changed the identity generation");
            Expect(retryCall.AppliedTuple.PolicyId.Length == 0 && retryCall.AppliedTuple.EffectiveRev == 0
                && retryCall.AppliedTuple.EffectiveHash.Length == 0,
                "the retry after a failed revoked marker write carried the pre-failure tuple");
            Expect(File.ReadAllText(store.PolicyPath, Encoding.UTF8) == KylinPolicyStore.SafeBaseline,
                "the retry after a failed revoked marker write did not keep the SafeBaseline");
            KylinPolicyGenerationRecord revokedMarker = generations.Load();
            Expect(revokedMarker.IdentityGeneration == 7
                && revokedMarker.PolicyDigest
                    == KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline),
                "the recovery after a failed revoked marker write did not rebind the marker to the baseline content");
            client.Abort();
        }
    }

    private static void Kylin_WatchTimeStoreRejectsOversizedFile()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinWatchTimeStore timeStore = new KylinWatchTimeStore(store, new FakePosixPermissions());
            Directory.CreateDirectory(store.MachineDataRoot);
            File.WriteAllText(timeStore.TimePath,
                new string('x', 1024 * 1024 + 1), Encoding.UTF8);
            Expect(timeStore.Load() == null,
                "an oversized trusted-time file was not rejected with a bounded read");
            File.WriteAllText(timeStore.TimePath, "{\"oversized\":true}", Encoding.UTF8);
            Expect(timeStore.Load() == null,
                "a non-NGTM1 trusted-time file was accepted");
            timeStore.Save(new WatchV1TimeRecord { ServerTimeUnixMs = 1700000000000, OffsetMs = -25 });
            WatchV1TimeRecord record = timeStore.Load();
            Expect(record != null && record.ServerTimeUnixMs == 1700000000000 && record.OffsetMs == -25,
                "a valid trusted-time record stopped round-tripping after the bound was added");
        }
    }

    private static void Kylin_LogindSessionEnumerationIsBounded()
    {
        StringBuilder overCap = new StringBuilder();
        for (int i = 0; i < 65; i++)
            overCap.Append((i + 1).ToString(CultureInfo.InvariantCulture))
                .Append(" 1000 user").Append(i.ToString(CultureInfo.InvariantCulture)).Append(" seat0 tty1\n");
        FakeLogindProcess overCapProcess = new FakeLogindProcess(LogindOutput(overCap.ToString()));
        LogindSessionSource overCapSource = new LogindSessionSource(overCapProcess, new FakeLoginUidReader(1001));
        Expect(overCapSource.ReadActiveSession() == null,
            "a 65-session enumeration was resolved instead of failing unresolved");
        Expect(overCapProcess.Commands.Count == 1
            && overCapProcess.Commands[0].StartsWith("loginctl list-sessions ", StringComparison.Ordinal),
            "the over-cap enumeration issued per-session show-session commands");

        StringBuilder atCap = new StringBuilder();
        LogindProcessResult[] scripted = new LogindProcessResult[65];
        scripted[0] = LogindOutput(BuildCapListing(64));
        for (int i = 0; i < 64; i++)
            scripted[i + 1] = LogindOutput("Name=user" + i.ToString(CultureInfo.InvariantCulture)
                + "\nState=closing\nActive=no\nLeader=4321\nType=tty\nClass=user\nSeat=seat0\nDisplay=\n");
        FakeLogindProcess atCapProcess = new FakeLogindProcess(scripted);
        LogindSessionSource atCapSource = new LogindSessionSource(atCapProcess, new FakeLoginUidReader(1001));
        KylinLoginSession resolved = atCapSource.ReadActiveSession();
        Expect(resolved != null && !resolved.HasActiveSession,
            "a 64-session enumeration of inactive sessions was not the resolved no-active-user state");
        Expect(atCapProcess.Commands.Count == 65,
            "the 64-session boundary enumeration did not use exactly one list plus 64 bounded show commands");
    }

    private static string RunBoundedLogindRead(byte[] bytes)
    {
        using (MemoryStream stream = new MemoryStream(bytes))
        using (StreamReader reader = new StreamReader(stream, new UTF8Encoding(false, true)))
        {
            return SystemLogindProcessRunner.ReadBoundedAsync(reader, SystemLogindProcessRunner.MaxStreamBytes)
                .GetAwaiter().GetResult();
        }
    }

    private static void Kylin_LogindStreamReadIsBounded()
    {
        int cap = SystemLogindProcessRunner.MaxStreamBytes;
        string atCap = new string('a', cap);
        string atCapResult = RunBoundedLogindRead(Encoding.UTF8.GetBytes(atCap));
        Expect(atCapResult != null && atCapResult.Length == cap
            && atCapResult[0] == 'a' && atCapResult[cap - 1] == 'a',
            "a loginctl stream exactly at the cap was rejected or not returned exactly");
        string overCap = new string('b', cap + 1);
        Expect(RunBoundedLogindRead(Encoding.UTF8.GetBytes(overCap)) == null,
            "a loginctl stream one byte over the cap was accepted");
        string unicode = "登录会话-loginctl-会话1\n" + new string('中', 100);
        string unicodeResult = RunBoundedLogindRead(Encoding.UTF8.GetBytes(unicode));
        Expect(string.Equals(unicodeResult, unicode, StringComparison.Ordinal),
            "the bounded loginctl read changed multi-byte UTF-8 content");
        Expect(RunBoundedLogindRead(Encoding.UTF8.GetBytes("7 1000 alice seat0 tty1\n"))
            == "7 1000 alice seat0 tty1\n",
            "the bounded loginctl read changed small content");
        Expect(RunBoundedLogindRead(new byte[0]) == "",
            "the bounded loginctl read did not return empty for an empty stream");
        ExpectThrows<ArgumentNullException>(
            () => SystemLogindProcessRunner.ReadBoundedAsync(null, cap).GetAwaiter().GetResult(),
            "a null reader was accepted");
        ExpectThrows<ArgumentOutOfRangeException>(
            () => SystemLogindProcessRunner.ReadBoundedAsync(
                new StreamReader(new MemoryStream(new byte[0]), Encoding.UTF8), 0).GetAwaiter().GetResult(),
            "a non-positive byte cap was accepted");

        // Empty output would resolve as NoActiveSession if the Overflow gate were removed.
        FakeLogindProcess overflowing = new FakeLogindProcess(
            new LogindProcessResult { Overflow = true, ExitCode = 0, StandardOutput = "" });
        LogindSessionSource overflowSource = new LogindSessionSource(overflowing, new FakeLoginUidReader(1001));
        Expect(overflowSource.ReadActiveSession() == null,
            "a loginctl read that overflowed the stream cap was resolved");
    }

    private static string BuildCapListing(int sessions)
    {
        StringBuilder listing = new StringBuilder();
        for (int i = 0; i < sessions; i++)
            listing.Append((i + 1).ToString(CultureInfo.InvariantCulture))
                .Append(" 1000 user").Append(i.ToString(CultureInfo.InvariantCulture)).Append(" seat0 tty1\n");
        return listing.ToString();
    }

    private static void Kylin_WatchSingleInFlightConcurrentBeginRace()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            SaveCanonicalTuple(store);
            KylinPolicyGenerationStore generations = new KylinPolicyGenerationStore(store, new FakePosixPermissions());
            generations.Save(7, KylinPolicyGenerationStore.ComputePolicyDigest(CanonicalPolicyText()));
            MemoryIdentityStore identities = new MemoryIdentityStore(NoActiveIdentity(7));
            FakeLoginSessionSource source = new FakeLoginSessionSource(KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession,
                KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession, KylinLoginSession.NoActiveSession);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            KylinWatchClient client = WatchClient(store, source, identities, transports, generations);

            const int racers = 8;
            ManualResetEventSlim start = new ManualResetEventSlim(false);
            KylinWatchStartStatus[] results = new KylinWatchStartStatus[racers];
            Task[] racersTasks = new Task[racers];
            for (int i = 0; i < racers; i++)
            {
                int index = i;
                bool retry = i % 2 == 1;
                racersTasks[i] = Task.Run(() =>
                {
                    start.Wait();
                    KylinWatchStartResult result = retry ? client.Retry() : client.BeginWatch();
                    results[index] = result.Status;
                });
            }
            try
            {
                start.Set();
                Expect(Task.WaitAll(racersTasks, 30000), "the concurrent BeginWatch/Retry race did not finish");
            }
            finally { start.Dispose(); }

            int started = 0;
            int alreadyInFlight = 0;
            for (int i = 0; i < racers; i++)
            {
                if (results[i] == KylinWatchStartStatus.Started) started++;
                else if (results[i] == KylinWatchStartStatus.AlreadyInFlight) alreadyInFlight++;
                else throw new Exception("racer " + i + " returned an unexpected status: " + results[i]);
            }
            Expect(started == 1 && alreadyInFlight == racers - 1,
                "the synchronized race produced " + started + " started and " + alreadyInFlight
                    + " already-in-flight results instead of exactly 1/" + (racers - 1));
            Expect(transports.CreateCount == 1 && transports.Transport.Calls.Count == 1,
                "the synchronized race created more than one transport request");
            Expect(transports.Transport.MaxActive == 1,
                "the synchronized race had more than one request active at once");
            Expect(identities.SaveCount == 0 && source.ReadCount == 1,
                "the synchronized race read or persisted the identity more than once");
            client.Abort();
        }
    }

    private static void Kylin_WatchCredentialFailuresPrintNoSecrets()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SavePolicy("previous-user-policy");
            FakeLoginSessionSource source = new FakeLoginSessionSource(null, KylinLoginSession.NoActiveSession);
            MemoryIdentityStore identities = new MemoryIdentityStore();
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            KylinWatchClient client = WatchClient(store, source, identities, transports);

            const string MalformedSentinel = "kylin-malformed-credential-sentinel-4a7f";
            string malformed = "{\"deviceId\":\"PC-001\",\"keyId\":\"key-001\",\"secretHex\":\""
                + WatchTestSecretHex + "\",\"extraField\":\"" + MalformedSentinel + "\"}";
            TextWriter originalOut = Console.Out;
            TextWriter originalError = Console.Error;
            StringWriter capturedOut = new StringWriter();
            StringWriter capturedError = new StringWriter();
            try
            {
                Console.SetOut(capturedOut);
                Console.SetError(capturedError);

                KylinWatchStartResult missing = client.BeginWatch();
                Expect(missing.Status == KylinWatchStartStatus.CredentialRequired && missing.Attempt == null,
                    "a missing credential did not fail closed with CredentialRequired");

                store.SaveCredential(Encoding.UTF8.GetBytes(malformed));
                KylinWatchStartResult malformedResult = client.BeginWatch();
                Expect(malformedResult.Status == KylinWatchStartStatus.CredentialRequired
                    && malformedResult.Attempt == null,
                    "a malformed credential with a duplicate-free extra field was accepted");
                Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                    "a malformed credential did not force the SafeBaseline");

                string output = capturedOut.ToString();
                string errorText = capturedError.ToString();
                Expect(output.IndexOf(MalformedSentinel, StringComparison.Ordinal) < 0
                    && errorText.IndexOf(MalformedSentinel, StringComparison.Ordinal) < 0,
                    "the malformed credential sentinel leaked to stdout or stderr");
                Expect(output.IndexOf(WatchTestSecretHex, StringComparison.Ordinal) < 0
                    && errorText.IndexOf(WatchTestSecretHex, StringComparison.Ordinal) < 0,
                    "the credential secretHex leaked to stdout or stderr");
                Expect(output.IndexOf("extraField", StringComparison.Ordinal) < 0
                    && errorText.IndexOf("extraField", StringComparison.Ordinal) < 0,
                    "the raw malformed credential JSON leaked to stdout or stderr");
                Expect(transports.CreateCount == 0 && transports.Transport.Calls.Count == 0
                    && identities.SaveCount == 0,
                    "a missing or malformed credential created a transport, request or identity");
            }
            finally
            {
                Console.SetOut(originalOut);
                Console.SetError(originalError);
            }
        }
    }

    private static readonly string[] ExpectedSelfCheckFields = new string[]
    {
        "OS", "arch", "displayServer", "wdaEffective", "supported", "degraded", "reason",
        "x11Libraries", "evidenceKey", "credential", "daemon"
    };

    private static void ExpectSelfCheckFields(JsonElement root, string description)
    {
        Expect(root.ValueKind == JsonValueKind.Object, description + " did not emit one JSON object");
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        int index = 0;
        foreach (JsonProperty property in root.EnumerateObject())
        {
            Expect(fields.Add(property.Name), description + " emitted a duplicate JSON field: " + property.Name);
            Expect(index < ExpectedSelfCheckFields.Length && property.Name == ExpectedSelfCheckFields[index],
                description + " emitted fields outside the pinned 11-field order at index " + index);
            index++;
        }
        Expect(index == ExpectedSelfCheckFields.Length && fields.Count == ExpectedSelfCheckFields.Length,
            description + " did not emit exactly the eleven capability fields in their pinned order");
    }

    private static void Kylin_SelfCheckOutputsCapabilityTruth()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), Encoding.UTF8.GetBytes(CredentialSentinel)),
                "the self-check fixture did not persist its credential sentinel");

            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();
            KylinCapabilities expected = KylinCapabilities.Probe();
            int exit = KylinClientCore.Run(new string[] { "--self-check" }, output, error);
            string json = output.ToString();
            Expect(exit == 0 && error.ToString().Length == 0, "--self-check failed");
            using (JsonDocument document = JsonDocument.Parse(json))
            {
                JsonElement root = document.RootElement;
                ExpectSelfCheckFields(root, "self-check");
                Expect(root.GetProperty("OS").GetString() == expected.OS, "self-check OS differed from Probe");
                Expect(root.GetProperty("arch").GetString() == expected.Arch, "self-check arch differed from Probe");
                Expect(root.GetProperty("displayServer").GetString() == "x11"
                    && root.GetProperty("displayServer").GetString() == expected.DisplayServer,
                    "self-check displayServer differed from the x11 fixture/Probe");
                Expect(!root.GetProperty("wdaEffective").GetBoolean() && !expected.WdaEffective,
                    "self-check did not explicitly disable WDA");
                Expect(root.GetProperty("supported").GetBoolean() == expected.Supported,
                    "self-check supported differed from Probe");
                Expect(root.GetProperty("degraded").GetBoolean() == expected.Degraded,
                    "self-check degraded differed from Probe");
                Expect(root.GetProperty("reason").GetString() == expected.Reason,
                    "self-check reason differed from Probe");
                if (!OperatingSystem.IsLinux())
                    Expect(root.GetProperty("x11Libraries").GetString() == "n/a-linux-only",
                        "self-check did not mark X11 library probing as Linux-only off Linux");
                Expect(root.GetProperty("evidenceKey").GetString() == "baked",
                    "self-check did not report the compiled evidence key");
                Expect(root.GetProperty("credential").GetString() == "provisioned",
                    "self-check did not report the isolated provisioned credential");
                Expect(root.GetProperty("daemon").GetString() == "available",
                    "self-check did not report daemon capability availability");
            }
            Expect(json.IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0
                && error.ToString().IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0,
                "self-check emitted credential material on stdout or stderr");

            File.Delete(store.CredentialPath);
            output.GetStringBuilder().Clear();
            error.GetStringBuilder().Clear();
            exit = KylinClientCore.Run(new string[] { "--self-check" }, output, error);
            Expect(exit == 0 && error.ToString().Length == 0, "--self-check failed without a credential");
            using (JsonDocument document = JsonDocument.Parse(output.ToString()))
            {
                ExpectSelfCheckFields(document.RootElement, "credential-less self-check");
                Expect(document.RootElement.GetProperty("credential").GetString() == "missing",
                    "self-check did not report the isolated missing credential");
            }

            output.GetStringBuilder().Clear();
            exit = KylinClientCore.Run(new string[] { "--version" }, output, error);
            Expect(exit == 0 && output.ToString().IndexOf("NetGuardKylinClient", StringComparison.Ordinal) >= 0,
                "--version did not identify the native client");
        }
    }

    private static void Kylin_SelfCheckCredentialProbeUnknownWithoutHome()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            Expect(KylinClientCore.ProbeCredentialStatus() == "provisioned",
                "the credential probe changed the normal provisioned state");
            File.Delete(store.CredentialPath);
            Expect(KylinClientCore.ProbeCredentialStatus() == "missing",
                "the credential probe changed the normal missing state");
            Expect(KylinClientCore.ProbeCredentialStatus(() => null, () => null) == "unknown",
                "injected empty home resolvers did not degrade to unknown without throwing");

            Environment.SetEnvironmentVariable("HOME", null);
            Environment.SetEnvironmentVariable("USERPROFILE", null);
            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();
            int exit = KylinClientCore.Run(new string[] { "--self-check" }, output, error);
            Expect(exit == 0 && error.ToString().Length == 0,
                "self-check threw or failed when HOME and UserProfile were unresolvable");
            using (JsonDocument document = JsonDocument.Parse(output.ToString()))
            {
                ExpectSelfCheckFields(document.RootElement, "home-less self-check");
                Expect(document.RootElement.GetProperty("credential").GetString() == "unknown",
                    "self-check did not honestly degrade an unresolvable credential probe to unknown");
            }
        }
    }

    private static void Kylin_WatermarkUnitContract()
    {
        string path = Path.Combine(FindRepoRoot(), "templates", "netguard-watermark.service");
        Expect(File.Exists(path), "templates/netguard-watermark.service is missing");
        byte[] bytes = File.ReadAllBytes(path);
        for (int i = 0; i < bytes.Length; i++)
            Expect(bytes[i] != 0x0D, "the watermark systemd template must use LF, not CRLF");

        Dictionary<string, List<string>> directives =
            ParseSystemdDirectives(File.ReadAllText(path, Encoding.UTF8));
        ExpectSingleSystemdDirective(directives, "Type", "simple");
        ExpectSingleSystemdDirective(directives, "Restart", "always");
        ExpectSingleSystemdDirective(directives, "RestartSec", "5");
        ExpectSingleSystemdDirective(directives, "ExecStart",
            "/opt/netguard/client/NetGuardKylinClient --daemon");
        ExpectSingleSystemdDirective(directives, "NoNewPrivileges", "true");
        ExpectSingleSystemdDirective(directives, "ProtectSystem", "strict");
        ExpectSingleSystemdDirective(directives, "ProtectHome", "read-only");
        ExpectSingleSystemdDirective(directives, "ReadOnlyPaths", "/etc/netguard");
        ExpectSingleSystemdDirective(directives, "ReadWritePaths", "/var/lib/netguard");
        ExpectSingleSystemdDirective(directives, "SyslogIdentifier", "netguard-watermark");
        ExpectSingleSystemdDirective(directives, "WantedBy", "multi-user.target");
        ExpectSingleSystemdDirectiveValue(directives, "Environment", "HOME=/root");
        ExpectSingleSystemdDirectiveValue(directives, "Environment",
            "DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract");
        Expect(!directives.ContainsKey("PrivateTmp"),
            "the watermark unit must reach the session X11 socket without PrivateTmp");
    }

    private static void ExpectSingleSystemdDirectiveValue(
        Dictionary<string, List<string>> directives, string key, string expectedValue)
    {
        List<string> values;
        Expect(directives.TryGetValue(key, out values), "the watermark unit is missing " + key);
        int count = 0;
        for (int i = 0; i < values.Count; i++)
            if (values[i] == expectedValue) count++;
        Expect(count == 1, "the watermark unit must contain exactly " + key + "=" + expectedValue);
    }

    private static void Kylin_BakedConstantIsDefaultHash()
    {
        Expect(KylinBakedConfig.UninstallKeyHash == "4785507d686d918efb022c81796ea945",
            "the Kylin baked uninstall hash does not match MD5(default password ASCII + CRLF)");
    }

    private static void Kylin_EvidenceKeyMaterialMatchesWindowsDomain()
    {
        Expect(KylinEvidenceKeys.VaultKeyMaterial()
                == "4785507d686d918efb022c81796ea945|NetGuardScreenVault|v1",
            "the Kylin evidence key material does not match the Windows ScreenVault domain");
        byte[] key = KylinEvidenceKeys.VaultKey();
        Expect(key.Length == 32, "the Kylin evidence key is not 32 bytes");

        byte[] plain = Encoding.UTF8.GetBytes("Kylin evidence key round-trip fixture");
        byte[] encrypted = EvidenceCrypto.Encrypt(plain, key, new byte[16]);
        string error;
        byte[] decrypted = EvidenceCrypto.Decrypt(encrypted, key, out error);
        Expect(error == "" && SameBytes(decrypted, plain),
            "the Kylin evidence key did not round-trip the legacy evidence envelope: " + error);
    }

    private static void Kylin_BuildScriptBakesKylinBakedSource()
    {
        string script = File.ReadAllText(
            Path.Combine(FindRepoRoot(), "build_client_kylin.bat"), Encoding.ASCII);
        string[] required = new string[]
        {
            "NG_UNINSTALL_PWD", "ng_kylin_pwd.txt", "certutil -hashfile",
            "4785507d686d918efb022c81796ea945", "KylinClient.Baked.cs", "AUTO-GENERATED"
        };
        for (int i = 0; i < required.Length; i++)
            Expect(script.IndexOf(required[i], StringComparison.Ordinal) >= 0,
                "the Kylin build script bake segment is missing: " + required[i]);

        int sdkStep = script.IndexOf("echo [1/5]", StringComparison.Ordinal);
        int passwordInput = script.IndexOf("set /p \"CFG_UPWD=", StringComparison.Ordinal);
        int restoreStep = script.IndexOf("echo [2/5]", StringComparison.Ordinal);
        Expect(sdkStep >= 0 && passwordInput > sdkStep && restoreStep > passwordInput,
            "the Kylin bake segment is not between the SDK probe and the first restore/publish step");
    }

    private static void Kylin_M1AcceptanceChecklistCoversRealMachineRisks()
    {
        string path = Path.Combine(FindRepoRoot(), "docs", "superpowers", "plans",
            "2026-12-15-kylin-acceptance-checklists.md");
        Expect(File.Exists(path), "the M1 real-machine acceptance checklist is missing");
        string text = File.ReadAllText(path, Encoding.UTF8);
        string[] required = new string[]
        {
            "## M1", "root xauth", "水印可见", "置顶", "锁屏", "换用户", "登出清理",
            "重启自启", "多屏", "离线冷启动", "缓存策略", "普通用户", "2303", "2403",
            "手机实拍", "HOME", "not_run", "预期输出"
        };
        for (int i = 0; i < required.Length; i++)
            Expect(text.IndexOf(required[i], StringComparison.Ordinal) >= 0,
                "the M1 acceptance checklist is missing: " + required[i]);
        Expect(text.IndexOf("root xauth", StringComparison.Ordinal)
            < text.IndexOf("水印可见", StringComparison.Ordinal),
            "the largest real-machine assumption (root xauth) must be the first M1 acceptance item");
    }

    private static string FindRepoRoot()
    {
        string candidate = AppContext.BaseDirectory;
        for (int i = 0; i < 10 && candidate != null; i++)
        {
            if (File.Exists(Path.Combine(candidate, "build_server_linux.bat"))
                && File.Exists(Path.Combine(candidate, "README.md"))
                && Directory.Exists(Path.Combine(candidate, "client-dotnet"))
                && Directory.Exists(Path.Combine(candidate, "templates")))
                return candidate;
            DirectoryInfo parent = Directory.GetParent(candidate);
            candidate = parent == null ? null : parent.FullName;
        }
        throw new Exception("the NetGuard repository root was not found above " + AppContext.BaseDirectory);
    }

    private static bool ContainsAscii(byte[] haystack, string needle)
    {
        byte[] pattern = Encoding.ASCII.GetBytes(needle);
        for (int offset = 0; offset + pattern.Length <= haystack.Length; offset++)
        {
            int matched = 0;
            while (matched < pattern.Length && haystack[offset + matched] == pattern[matched]) matched++;
            if (matched == pattern.Length) return true;
        }
        return false;
    }

    private static string RunClientExe(string exePath, string argument)
    {
        ProcessStartInfo start = new ProcessStartInfo(exePath, argument);
        start.UseShellExecute = false;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        start.CreateNoWindow = true;
        using (Process process = Process.Start(start))
        {
            string output = process.StandardOutput.ReadToEnd();
            string error = process.StandardError.ReadToEnd();
            Expect(process.WaitForExit(60000), "the packaged win-x64 client did not exit within 60s for " + argument);
            Expect(process.ExitCode == 0, "the packaged win-x64 client exited " + process.ExitCode + " for " + argument);
            Expect(error.Length == 0, "the packaged win-x64 client wrote to stderr for " + argument + ": " + error);
            return output;
        }
    }

    private static string ReplaceFirst(string text, string oldValue, string newValue)
    {
        int offset = text.IndexOf(oldValue, StringComparison.Ordinal);
        Expect(offset >= 0, "mutation fixture did not contain: " + oldValue);
        return text.Substring(0, offset) + newValue + text.Substring(offset + oldValue.Length);
    }

    private static Dictionary<string, List<string>> ParseSystemdDirectives(string text)
    {
        Dictionary<string, List<string>> directives =
            new Dictionary<string, List<string>>(StringComparer.Ordinal);
        string[] lines = text.Split(new char[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
            if (line.StartsWith("[", StringComparison.Ordinal)
                && line.EndsWith("]", StringComparison.Ordinal)) continue;
            int equals = line.IndexOf('=');
            Expect(equals > 0, "invalid non-comment systemd directive line: " + line);
            string key = line.Substring(0, equals).Trim();
            string value = line.Substring(equals + 1).Trim();
            Expect(key.Length > 0, "systemd directive has an empty name: " + line);
            List<string> values;
            if (!directives.TryGetValue(key, out values))
            {
                values = new List<string>();
                directives.Add(key, values);
            }
            values.Add(value);
        }
        return directives;
    }

    private static void ExpectSingleSystemdDirective(
        Dictionary<string, List<string>> directives, string key, string expectedValue)
    {
        List<string> values;
        Expect(directives.TryGetValue(key, out values)
            && values.Count == 1 && values[0] == expectedValue,
            "the Kylin systemd unit must contain exactly " + key + "=" + expectedValue
                + " with no missing or duplicate directive");
    }

    private static void ExpectSystemdUnitContract(string serviceText)
    {
        Dictionary<string, List<string>> directives = ParseSystemdDirectives(serviceText);
        ExpectSingleSystemdDirective(directives, "Type", "oneshot");
        ExpectSingleSystemdDirective(directives, "ExecStart",
            "/opt/netguard/client/NetGuardKylinClient --self-check");
        ExpectSingleSystemdDirective(directives, "NoNewPrivileges", "true");
        ExpectSingleSystemdDirective(directives, "ProtectSystem", "strict");
        ExpectSingleSystemdDirective(directives, "ReadOnlyPaths", "/etc/netguard");
        ExpectSingleSystemdDirective(directives, "ProtectHome", "true");
        ExpectSingleSystemdDirective(directives, "ReadWritePaths", "/var/lib/netguard");
        Expect(!directives.ContainsKey("Restart"),
            "the oneshot self-check unit must not contain any actual Restart directive");

        const string extractionDirective =
            "DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract";
        List<string> environment;
        Expect(directives.TryGetValue("Environment", out environment),
            "the Kylin systemd unit is missing Environment=" + extractionDirective);
        int extractionCount = 0;
        for (int i = 0; i < environment.Count; i++)
        {
            if (!environment[i].StartsWith("DOTNET_BUNDLE_EXTRACT_BASE_DIR=", StringComparison.Ordinal))
                continue;
            extractionCount++;
            Expect(environment[i] == extractionDirective,
                "the Kylin systemd unit has a conflicting bundle extraction directory");
        }
        Expect(extractionCount == 1,
            "the Kylin systemd unit must contain exactly Environment=" + extractionDirective);

        foreach (KeyValuePair<string, List<string>> directive in directives)
        {
            for (int i = 0; i < directive.Value.Count; i++)
                Expect(directive.Value[i].IndexOf("/home", StringComparison.Ordinal) < 0,
                    "the Kylin systemd unit opened /home through " + directive.Key);
        }
    }

    private static void ExpectSystemdMutationRejected(
        string valid, string oldValue, string newValue, string mutation)
    {
        string changed = ReplaceFirst(valid, oldValue, newValue);
        ExpectThrows<Exception>(() => ExpectSystemdUnitContract(changed),
            "the systemd parser accepted the mutation: " + mutation);
    }

    private static List<string> ParseBatchLogicalCommands(string script)
    {
        List<string> commands = new List<string>();
        string logical = null;
        string[] lines = script.Split(new char[] { '\n' }, StringSplitOptions.None);
        for (int i = 0; i < lines.Length; i++)
        {
            string part = lines[i].Trim();
            if (part.Length == 0 && logical == null) continue;
            bool continued = part.EndsWith("^", StringComparison.Ordinal);
            if (continued) part = part.Substring(0, part.Length - 1).TrimEnd();
            logical = logical == null ? part : logical + " " + part;
            if (continued) continue;
            if (logical.Length > 0) commands.Add(logical);
            logical = null;
        }
        Expect(logical == null, "the build script has an unterminated caret continuation");
        return commands;
    }

    private static List<string> TokenizeBatchCommand(string command)
    {
        List<string> tokens = new List<string>();
        StringBuilder token = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < command.Length; i++)
        {
            char c = command[i];
            if (c == '"')
            {
                quoted = !quoted;
                continue;
            }
            if (char.IsWhiteSpace(c) && !quoted)
            {
                if (token.Length > 0)
                {
                    tokens.Add(token.ToString());
                    token.Clear();
                }
                continue;
            }
            token.Append(c);
        }
        Expect(!quoted, "the build script has an unterminated quoted command: " + command);
        if (token.Length > 0) tokens.Add(token.ToString());
        return tokens;
    }

    private static List<string> BatchOptionValues(List<string> tokens, string option)
    {
        List<string> values = new List<string>();
        for (int i = 0; i + 1 < tokens.Count; i++)
            if (tokens[i] == option) values.Add(tokens[i + 1]);
        return values;
    }

    private static void ExpectBatchOption(
        List<string> tokens, string option, string expectedValue, string commandDescription)
    {
        List<string> values = BatchOptionValues(tokens, option);
        Expect(values.Count == 1 && values[0] == expectedValue,
            commandDescription + " must contain exactly " + option + " " + expectedValue);
    }

    private static void ExpectBatchFlag(
        List<string> tokens, string flag, string commandDescription)
    {
        int count = 0;
        for (int i = 0; i < tokens.Count; i++) if (tokens[i] == flag) count++;
        Expect(count == 1, commandDescription + " must contain exactly " + flag);
    }

    private static bool IsDotnetBatchCommand(List<string> tokens, string verb)
    {
        return tokens.Count >= 2 && tokens[0] == "%DOTNET%" && tokens[1] == verb;
    }

    private static void ExpectOfflineBuildContract(string script)
    {
        List<string> commands = ParseBatchLogicalCommands(script);
        List<List<string>> restores = new List<List<string>>();
        List<List<string>> publishes = new List<List<string>>();
        for (int i = 0; i < commands.Count; i++)
        {
            List<string> tokens = TokenizeBatchCommand(commands[i]);
            if (IsDotnetBatchCommand(tokens, "restore")) restores.Add(tokens);
            if (IsDotnetBatchCommand(tokens, "publish")) publishes.Add(tokens);
        }
        Expect(restores.Count == 2 && publishes.Count == 2,
            "the build script must contain exactly one restore and one publish for each of the two RIDs");

        string[] rids = new string[] { "linux-arm64", "win-x64" };
        const string offlineSource = "%ROOT%client-dotnet\\publish\\.offline-source";
        for (int r = 0; r < rids.Length; r++)
        {
            string rid = rids[r];
            List<string> restore = null;
            List<string> publish = null;
            for (int i = 0; i < restores.Count; i++)
            {
                if (!BatchOptionValues(restores[i], "-r").Contains(rid)) continue;
                Expect(restore == null, "duplicate " + rid + " restore command");
                restore = restores[i];
            }
            for (int i = 0; i < publishes.Count; i++)
            {
                if (!BatchOptionValues(publishes[i], "-r").Contains(rid)) continue;
                Expect(publish == null, "duplicate " + rid + " publish command");
                publish = publishes[i];
            }
            Expect(restore != null, "the build script has no restore command for " + rid);
            Expect(publish != null, "the build script has no publish command for " + rid);
            ExpectBatchOption(restore, "-r", rid, rid + " restore");
            ExpectBatchOption(restore, "--source", offlineSource, rid + " offline restore");
            for (int i = 0; i < restore.Count; i++)
            {
                Expect(!restore[i].StartsWith("-s", StringComparison.Ordinal)
                    || restore[i].StartsWith("--", StringComparison.Ordinal),
                    rid + " restore contains an additional NuGet source alias");
                Expect(restore[i].IndexOf("RestoreSources", StringComparison.OrdinalIgnoreCase) < 0,
                    rid + " restore must use its sole --source rather than a RestoreSources override");
            }
            ExpectBatchOption(publish, "-r", rid, rid + " publish");
            ExpectBatchOption(publish, "--self-contained", "true", rid + " publish");
            ExpectBatchFlag(publish, "--no-restore", rid + " offline publish");
        }
    }

    private static void ExpectOfflineMutationRejected(
        string valid, string oldValue, string newValue, string mutation)
    {
        string changed = ReplaceFirst(valid, oldValue, newValue);
        ExpectThrows<Exception>(() => ExpectOfflineBuildContract(changed),
            "the offline batch parser accepted the mutation: " + mutation);
    }

    // Real published packages, not script text: the binary and systemd unit must
    // exist on disk, carry the right image identity, and contain no credential or
    // runtime state. The linux-arm64 binary is NEVER executed on Windows - its
    // checks are static ELF/bundle evidence, and every real Kylin execution
    // remains not_run.
    private static void Kylin_PackageContainsExpectedBinarySystemdAndNoSecrets()
    {
        string repoRoot = FindRepoRoot();
        string serviceTemplatePath = Path.Combine(repoRoot, "templates", "netguard-kylin-client.service");
        Expect(File.Exists(serviceTemplatePath), "templates/netguard-kylin-client.service is missing");
        string serviceText = File.ReadAllText(serviceTemplatePath, Encoding.UTF8);

        // Parse effective non-comment directives rather than accepting comments,
        // prefixes or a conflicting duplicate. The mutation fixture proves that
        // comments cannot satisfy the contract and cannot cause false failures.
        ExpectSystemdUnitContract(serviceText);
        string validUnit = string.Join("\n", new string[]
        {
            "[Service]",
            "# Type=oneshot",
            "# ExecStart=/opt/netguard/client/NetGuardKylinClient --self-check",
            "# Restart=always and ReadWritePaths=/home are comments only",
            "# NoNewPrivileges=true ProtectSystem=strict ProtectHome=true",
            "# ReadOnlyPaths=/etc/netguard ReadWritePaths=/var/lib/netguard",
            "# Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract",
            "Type=oneshot",
            "ExecStart=/opt/netguard/client/NetGuardKylinClient --self-check",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "ReadOnlyPaths=/etc/netguard",
            "ProtectHome=true",
            "ReadWritePaths=/var/lib/netguard",
            "Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract"
        });
        ExpectSystemdUnitContract(validUnit);
        ExpectSystemdMutationRejected(validUnit,
            "\nEnvironment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract",
            "\n# Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract",
            "missing bundle extraction directive");
        ExpectSystemdMutationRejected(validUnit,
            "\nExecStart=/opt/netguard/client/NetGuardKylinClient --self-check",
            "\nExecStart=/bin/false", "comment-only self-check");
        ExpectSystemdMutationRejected(validUnit,
            "\nType=oneshot", "\nType=simple", "comment-only oneshot");
        ExpectSystemdMutationRejected(validUnit,
            "\nNoNewPrivileges=true", "\nNoNewPrivileges=false", "disabled NoNewPrivileges");
        ExpectSystemdMutationRejected(validUnit,
            "\nProtectSystem=strict", "\nProtectSystem=full", "weakened ProtectSystem");
        ExpectSystemdMutationRejected(validUnit,
            "\nReadOnlyPaths=/etc/netguard", "\nReadOnlyPaths=/etc/other", "wrong read-only path");
        ExpectSystemdMutationRejected(validUnit,
            "\nProtectHome=true", "\nProtectHome=false", "ProtectHome=false");
        ExpectSystemdMutationRejected(validUnit,
            "\nType=oneshot", "\nType=oneshot\nRestart=always", "actual Restart directive");
        ExpectSystemdMutationRejected(validUnit,
            "\nProtectHome=true", "\nProtectHome=true\nProtectHome=false",
            "conflicting ProtectHome duplicates");
        ExpectSystemdMutationRejected(validUnit,
            "\nReadWritePaths=/var/lib/netguard",
            "\nReadWritePaths=/var/lib/netguard\nReadWritePaths=/var/lib/other",
            "conflicting writable-path duplicates");
        ExpectSystemdMutationRejected(validUnit,
            "\nEnvironment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract",
            "\nEnvironment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract"
                + "\nEnvironment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/root/.net",
            "conflicting extraction-directory duplicates");
        ExpectSystemdMutationRejected(validUnit,
            "\nReadWritePaths=/var/lib/netguard", "\nReadWritePaths=/home",
            "actual /home directive");
        byte[] serviceTemplateBytes = File.ReadAllBytes(serviceTemplatePath);
        for (int i = 0; i < serviceTemplateBytes.Length; i++)
            Expect(serviceTemplateBytes[i] != 0x0D, "the Kylin systemd template must use LF, not CRLF");

        string[][] packages = new string[][]
        {
            new string[] { "win-x64", "NetGuardKylinClient.exe" },
            new string[] { "linux-arm64", "NetGuardKylinClient" }
        };
        for (int p = 0; p < packages.Length; p++)
        {
            string rid = packages[p][0];
            string binaryName = packages[p][1];
            string packageDir = Path.Combine(repoRoot, "client-dotnet", "publish", rid);
            Expect(Directory.Exists(packageDir),
                "the " + rid + " publish package directory is missing (run build_client_kylin.bat first)");
            string binary = Path.Combine(packageDir, binaryName);
            Expect(File.Exists(binary), "the " + rid + " package does not contain " + binaryName);
            string serviceCopy = Path.Combine(packageDir, "netguard-kylin-client.service");
            Expect(File.Exists(serviceCopy), "the " + rid + " package does not contain the systemd unit");
            Expect(SameBytes(File.ReadAllBytes(serviceCopy), serviceTemplateBytes),
                "the " + rid + " package systemd unit differs from templates/netguard-kylin-client.service");

            string[] files = Directory.GetFiles(packageDir, "*", SearchOption.AllDirectories);
            Expect(files.Length == 2,
                "the " + rid + " package must contain exactly the binary and the systemd unit, found "
                    + files.Length + " files");
            for (int i = 0; i < files.Length; i++)
            {
                string name = Path.GetFileName(files[i]);
                Expect(name == binaryName || name == "netguard-kylin-client.service",
                    "the " + rid + " package contains an unexpected file: " + name);
            }

            // Runtime state and credential file names must never ship in a package.
            string[] forbiddenNames = new string[]
            {
                "device.credential", "policy.cache", "policy.lock", "identity-v1.json",
                "policy-generation-v1.json", "watch-time-v1.txt"
            };
            for (int i = 0; i < files.Length; i++)
            {
                string name = Path.GetFileName(files[i]);
                for (int f = 0; f < forbiddenNames.Length; f++)
                    Expect(name.IndexOf(forbiddenNames[f], StringComparison.OrdinalIgnoreCase) < 0,
                        "the " + rid + " package contains the forbidden runtime state file " + name);
            }

            // Secret VALUES (never field names) must be absent from every file.
            string[] secrets = new string[]
            {
                CredentialSentinel,
                "kylin-malformed-credential-sentinel-4a7f",
                WatchTestSecretHex
            };
            for (int i = 0; i < files.Length; i++)
            {
                byte[] contents = File.ReadAllBytes(files[i]);
                for (int s = 0; s < secrets.Length; s++)
                    Expect(!ContainsAscii(contents, secrets[s]),
                        "the " + rid + " package file " + Path.GetFileName(files[i])
                            + " contains the test secret sentinel value");
            }

            byte[] binaryBytes = File.ReadAllBytes(binary);
            Expect(binaryBytes.Length > 1024 * 1024,
                "the " + rid + " binary is implausibly small for a self-contained package");

            if (rid == "win-x64")
            {
                Expect(binaryBytes[0] == (byte)'M' && binaryBytes[1] == (byte)'Z',
                    "the win-x64 binary is not a PE image");
                // Real execution of the packaged win-x64 client, not script text.
                string selfCheck;
                using (IsolatedInstall isolated = new IsolatedInstall())
                {
                    selfCheck = RunClientExe(binary, "--self-check");
                }
                using (JsonDocument document = JsonDocument.Parse(selfCheck))
                {
                    JsonElement root = document.RootElement;
                    ExpectSelfCheckFields(root, "the packaged --self-check");
                    Expect(root.GetProperty("OS").GetString() == "windows",
                        "the win-x64 package smoke did not report OS=windows");
                    Expect(root.GetProperty("arch").GetString() == "x64",
                        "the win-x64 package smoke did not report arch=x64");
                    Expect(!root.GetProperty("wdaEffective").GetBoolean(),
                        "the win-x64 package smoke did not report wdaEffective=false");
                    Expect(root.GetProperty("x11Libraries").GetString() == "n/a-linux-only",
                        "the win-x64 package smoke did not mark X11 probing Linux-only");
                    Expect(root.GetProperty("evidenceKey").GetString() == "baked",
                        "the win-x64 package smoke did not report the baked evidence key");
                    Expect(root.GetProperty("credential").GetString() == "missing",
                        "the win-x64 package smoke did not report the isolated missing credential");
                    Expect(root.GetProperty("daemon").GetString() == "available",
                        "the win-x64 package smoke did not report daemon availability");
                }
                string version = RunClientExe(binary, "--version");
                Expect(version.IndexOf("NetGuardKylinClient", StringComparison.Ordinal) >= 0,
                    "the packaged --version did not identify the client");
            }
            else
            {
                // linux-arm64 must never be executed on Windows. Static evidence
                // only: ELF identity, AArch64 machine, self-contained bundle
                // size and the embedded .NET runtime manifest. Real execution on
                // Kylin hardware remains not_run.
                Expect(binaryBytes[0] == 0x7F && binaryBytes[1] == (byte)'E'
                    && binaryBytes[2] == (byte)'L' && binaryBytes[3] == (byte)'F',
                    "the linux-arm64 binary is not an ELF image");
                Expect(binaryBytes[4] == 2, "the linux-arm64 binary is not ELF64");
                Expect(binaryBytes[5] == 1, "the linux-arm64 binary is not little-endian");
                Expect(binaryBytes[18] == 0xB7 && binaryBytes[19] == 0x00,
                    "the linux-arm64 binary e_machine is not AArch64 (0xB7)");
                Expect(binaryBytes.Length >= 25 * 1024 * 1024,
                    "the linux-arm64 binary is too small to be a self-contained .NET bundle");
                Expect(ContainsAscii(binaryBytes, "System.Runtime.dll"),
                    "the linux-arm64 binary does not embed the .NET runtime assembly manifest");
                Expect(ContainsAscii(binaryBytes, "System.Private.CoreLib"),
                    "the linux-arm64 binary does not embed the .NET core library");
            }
        }
    }

    private static void Kylin_BuildUsesExistingOfflineDotnetAndCache()
    {
        string repoRoot = FindRepoRoot();
        string scriptPath = Path.Combine(repoRoot, "build_client_kylin.bat");
        Expect(File.Exists(scriptPath), "build_client_kylin.bat is missing");
        byte[] scriptBytes = File.ReadAllBytes(scriptPath);
        for (int i = 0; i < scriptBytes.Length; i++)
            Expect(scriptBytes[i] <= 0x7F, "build_client_kylin.bat is not pure ASCII at byte " + i);
        string script = Encoding.ASCII.GetString(scriptBytes);

        // Reuses the portable SDK probe: NG_DOTNET, repo-local dotnet folder,
        // then the existing user-scope SDK. The script never installs anything.
        Expect(script.IndexOf("NG_DOTNET", StringComparison.Ordinal) >= 0,
            "the build script does not honor NG_DOTNET");
        Expect(script.IndexOf("dotnet\\dotnet.exe", StringComparison.Ordinal) >= 0,
            "the build script does not probe the repo-local dotnet folder");
        Expect(script.IndexOf("LOCALAPPDATA", StringComparison.Ordinal) >= 0,
            "the build script does not probe the existing user-scope SDK");

        // Offline NuGet reuse: NG_NUGET_PACKAGES / repo-local nuget-cache / default.
        Expect(script.IndexOf("NG_NUGET_PACKAGES", StringComparison.Ordinal) >= 0,
            "the build script does not honor NG_NUGET_PACKAGES");
        Expect(script.IndexOf("nuget-cache", StringComparison.Ordinal) >= 0,
            "the build script does not probe the repo-local nuget cache");
        Expect(script.IndexOf("NUGET_PACKAGES", StringComparison.Ordinal) >= 0,
            "the build script does not route restore through the resolved NuGet cache");

        // Publishes both RIDs self-contained single-file into client-dotnet\publish.
        Expect(script.IndexOf("NetGuardKylinClient.csproj", StringComparison.Ordinal) >= 0,
            "the build script does not publish the client project");
        Expect(script.IndexOf("-r linux-arm64", StringComparison.Ordinal) >= 0,
            "the build script does not publish linux-arm64");
        Expect(script.IndexOf("-r win-x64", StringComparison.Ordinal) >= 0,
            "the build script does not publish win-x64");
        Expect(script.IndexOf("--self-contained true", StringComparison.Ordinal) >= 0,
            "the build script does not publish self-contained");
        Expect(script.IndexOf("PublishSingleFile=true", StringComparison.Ordinal) >= 0,
            "the build script does not publish single-file packages");
        Expect(script.IndexOf("client-dotnet\\publish\\linux-arm64", StringComparison.Ordinal) >= 0,
            "the build script does not target client-dotnet\\publish\\linux-arm64");
        Expect(script.IndexOf("client-dotnet\\publish\\win-x64", StringComparison.Ordinal) >= 0,
            "the build script does not target client-dotnet\\publish\\win-x64");
        Expect(script.IndexOf("templates\\netguard-kylin-client.service", StringComparison.Ordinal) >= 0,
            "the build script does not copy the systemd unit into the packages");

        // Never downloads, and never writes into the release tree.
        string[] downloads = new string[]
        {
            "dotnet-install", "Invoke-WebRequest", "Start-BitsTransfer", "wget", "curl",
            "https://dot.net", "aka.ms"
        };
        for (int i = 0; i < downloads.Length; i++)
            Expect(script.IndexOf(downloads[i], StringComparison.OrdinalIgnoreCase) < 0,
                "the offline build script references " + downloads[i]);
        Expect(script.IndexOf("release\\", StringComparison.OrdinalIgnoreCase) < 0
            && script.IndexOf("release/", StringComparison.OrdinalIgnoreCase) < 0,
            "the build script writes into the release tree");
        ExpectOfflineBuildContract(script);
        ExpectOfflineMutationRejected(script,
            " --source \"%ROOT%client-dotnet\\publish\\.offline-source\"", "",
            "linux-arm64 restore lost its sole local source while win-x64 retained one");
        ExpectOfflineMutationRejected(script,
            " --no-restore", "", "linux-arm64 publish lost --no-restore while win-x64 retained it");
        ExpectOfflineMutationRejected(script,
            "--self-contained true", "--self-contained false",
            "linux-arm64 publish was not self-contained while win-x64 remained self-contained");
        ExpectOfflineMutationRejected(script,
            "-r linux-arm64 --source", "-r win-x64 --source",
            "linux-arm64 restore was replaced by a duplicate win-x64 restore");
        ExpectOfflineMutationRejected(script,
            "--source \"%ROOT%client-dotnet\\publish\\.offline-source\"",
            "--source \"%ROOT%client-dotnet\\publish\\.other-source\"",
            "linux-arm64 restore used a different source");
        Expect(script.IndexOf("set \"DOTNET_CLI_TELEMETRY_OPTOUT=1\"", StringComparison.Ordinal) >= 0,
            "the offline build script does not disable .NET CLI telemetry");
        Expect(script.IndexOf("set \"DOTNET_NOLOGO=1\"", StringComparison.Ordinal) >= 0,
            "the offline build script does not disable the .NET CLI logo");
        Expect(script.IndexOf("README section 17.6", StringComparison.Ordinal) >= 0,
            "the SDK hint does not point to the offline SDK recipe in README 17.6");
        string testProject = File.ReadAllText(Path.Combine(repoRoot, "client-dotnet", "NetGuardKylinClient.Tests.csproj"), Encoding.UTF8);
        Expect(testProject.IndexOf("<UseAppHost>false</UseAppHost>", StringComparison.Ordinal) >= 0,
            "the test project can regress to apphost after self-contained publish leaves hostfxr in its output");
    }

    private static void Kylin_DocsDoNotClaimWdaOrX11Complete()
    {
        string repoRoot = FindRepoRoot();
        string[] docs = new string[]
        {
            Path.Combine(repoRoot, "README.md"),
            Path.Combine(repoRoot, "使用手册.md")
        };
        // Both docs must state the real phase 0/1 boundary: headless foundation,
        // no X11 visible watermark, no complete clipboard control, WDA false with
        // no equivalent, Wayland degraded, LoongArch/MIPS unsupported, win-x64
        // proven only on the local build machine, all physical Kylin items
        // not_run, and the root-owned machine layout.
        string[] requiredStatements = new string[]
        {
            "build_client_kylin.bat",
            "netguard-kylin-client.service",
            "client-dotnet\\publish",
            "wdaEffective=false",
            "无 X11 可见水印",
            "剪贴板",
            "Wayland",
            "LoongArch",
            "MIPS",
            "win-x64",
            "只证明",
            "not_run",
            "oneshot",
            "DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract",
            "/etc/netguard",
            "/var/lib/netguard",
            "root 所有"
        };
        for (int d = 0; d < docs.Length; d++)
        {
            Expect(File.Exists(docs[d]), "the boundary documentation is missing: " + docs[d]);
            string text = File.ReadAllText(docs[d], Encoding.UTF8);
            for (int s = 0; s < requiredStatements.Length; s++)
                Expect(text.IndexOf(requiredStatements[s], StringComparison.Ordinal) >= 0,
                    Path.GetFileName(docs[d]) + " does not state the required boundary: "
                        + requiredStatements[s]);
        }
    }

    // The credential destination must be refused when it is a symbolic link,
    // BEFORE any chmod or replace is attempted. Windows cannot create symlinks
    // without elevation, so the rejection is proven through an injected guard
    // plus a real-file native check; a real symlink probe runs only when the OS
    // grants creation, and real Kylin symlink/directory permission validation
    // stays not_run.
    private static void Kylin_CredentialDestinationSymlinkRejectedBeforeChmodOrReplace()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            NativeDestinationLinkGuard native = new NativeDestinationLinkGuard();
            string plainDir = Path.Combine(isolated.TempRoot, "plain");
            Directory.CreateDirectory(plainDir);
            string plainFile = Path.Combine(plainDir, "ordinary.txt");
            File.WriteAllText(plainFile, "x", Encoding.UTF8);
            Expect(!native.IsSymbolicLink(plainFile),
                "the native link guard reported a regular file as a link");
            Expect(!native.IsSymbolicLink(Path.Combine(plainDir, "missing.txt")),
                "the native link guard reported a missing file as a link");
            string realLink = Path.Combine(plainDir, "real-link");
            bool realLinkCreated = false;
            try
            {
                File.CreateSymbolicLink(realLink, plainFile);
                realLinkCreated = true;
            }
            catch (IOException ex)
            {
                Console.WriteLine("NOT_RUN real-symlink creation failed with " + ex.GetType().Name
                    + "; injected rejection checks follow");
            }
            catch (UnauthorizedAccessException ex)
            {
                Console.WriteLine("NOT_RUN real-symlink creation requires privilege ("
                    + ex.GetType().Name + "); injected rejection checks follow");
            }
            catch (PlatformNotSupportedException ex)
            {
                Console.WriteLine("NOT_RUN real-symlink creation is unsupported ("
                    + ex.GetType().Name + "); injected rejection checks follow");
            }
            if (realLinkCreated)
            {
                Console.WriteLine("PASS real-symlink creation");
                // Detection is deliberately outside every creation catch: a false
                // native result is a suite failure, never a NOT_RUN creation skip.
                Expect(native.IsSymbolicLink(realLink),
                    "the native link guard missed a real symlink after successful creation");
                Console.WriteLine("PASS real-symlink detection");
            }

            FakePosixPermissions permissions = new FakePosixPermissions();
            FakeDestinationLinkGuard guard = new FakeDestinationLinkGuard();
            KylinPolicyStore store = new KylinPolicyStore(permissions, null, guard);
            store.SaveCredential(Encoding.UTF8.GetBytes("first-real-credential"));
            Expect(File.Exists(store.CredentialPath) && permissions.Requests.Count >= 1,
                "the non-link credential write did not proceed");

            guard.LinkPath = store.CredentialPath;
            permissions.Requests.Clear();
            ExpectThrows<InvalidOperationException>(
                () => store.SaveCredential(Encoding.UTF8.GetBytes("credential-through-link")),
                "a symlink credential destination was accepted");
            Expect(permissions.Requests.Count == 0,
                "the rejected symlink write issued chmod requests before failing");
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath),
                Encoding.UTF8.GetBytes("first-real-credential")),
                "the rejected symlink write replaced or damaged the existing credential bytes");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);

            // Link-state read failures are fail-closed through the same injected
            // seam. Neither exception may turn into "not a link" and reach chmod.
            permissions.Requests.Clear();
            KylinPolicyStore ioFailureStore = new KylinPolicyStore(permissions, null,
                new ThrowingDestinationLinkGuard(new IOException("injected link-state read failure")));
            ExpectThrows<IOException>(
                () => ioFailureStore.SaveCredential(Encoding.UTF8.GetBytes("credential-after-io-failure")),
                "an IOException while reading link state was accepted as a non-link destination");
            KylinPolicyStore accessFailureStore = new KylinPolicyStore(permissions, null,
                new ThrowingDestinationLinkGuard(new UnauthorizedAccessException("injected link-state access failure")));
            ExpectThrows<UnauthorizedAccessException>(
                () => accessFailureStore.SaveCredential(Encoding.UTF8.GetBytes("credential-after-access-failure")),
                "an UnauthorizedAccessException while reading link state was accepted as a non-link destination");
            Expect(permissions.Requests.Count == 0,
                "a link-state read failure issued chmod requests before failing closed");
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath),
                Encoding.UTF8.GetBytes("first-real-credential")),
                "a link-state read failure replaced or damaged the existing credential bytes");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            store.SavePolicy("policy-after-link-rejection");
            Expect(store.LoadPolicy() == "policy-after-link-rejection",
                "policy writes were blocked by the credential link guard");
        }
    }

    private static void Kylin_X11FakeRecordsFramesAndConnectArgs()
    {
        FakeX11Screen screen = new FakeX11Screen();
        KylinRect sampleRect = new KylinRect { X = 3, Y = 4, Width = 20, Height = 10 };
        ExpectThrows<InvalidOperationException>(() => screen.SampleLuminance(sampleRect),
            "the X11 fake sampled luminance before connecting");
        ExpectThrows<InvalidOperationException>(() => screen.CaptureFullScreen(),
            "the X11 fake captured a frame before connecting");

        KylinX11Session session = screen.Connect(":0", "/home/alice/.Xauthority");
        Expect(screen.IsConnected, "the X11 fake did not enter the connected state");
        Expect(session.Connected && session.FailureReason == "",
            "the X11 fake returned an unsuccessful session after connecting");
        Expect(screen.DisplayName == ":0", "the X11 fake did not record the display name");
        Expect(screen.XauthorityPath == "/home/alice/.Xauthority",
            "the X11 fake did not record the Xauthority path");

        KylinVisualFrame first = new KylinVisualFrame
        {
            Commands = new List<KylinDrawCommand>
            {
                new KylinDrawCommand { Text = "first", X = 11, Y = 12 }
            }
        };
        KylinVisualFrame second = new KylinVisualFrame
        {
            Commands = new List<KylinDrawCommand>
            {
                new KylinDrawCommand { Text = "second-a", X = 21, Y = 22 },
                new KylinDrawCommand { Text = "second-b", X = 31, Y = 32 }
            }
        };
        screen.Present(first);
        screen.Present(second);
        Expect(screen.Frames.Count == 2, "the X11 fake did not record both presented frames");
        Expect(screen.Frames[0].Commands.Count == 1 && screen.Frames[0].Commands[0].Text == "first",
            "the X11 fake did not preserve the first command sequence");
        Expect(screen.Frames[1].Commands.Count == 2
            && screen.Frames[1].Commands[0].Text == "second-a"
            && screen.Frames[1].Commands[1].Text == "second-b",
            "the X11 fake did not preserve the second command sequence");

        screen.Raise();
        screen.Raise();
        Expect(screen.RaiseCount == 2, "the X11 fake did not record every Raise call");

        screen.LuminanceQueue.Enqueue(37);
        screen.LuminanceQueue.Enqueue(212);
        Expect(screen.SampleLuminance(sampleRect) == 37,
            "the X11 fake did not return the first scripted luminance");
        Expect(screen.SampleLuminance(sampleRect) == 212,
            "the X11 fake did not dequeue the second scripted luminance");

        KylinCaptureFrame injected = new KylinCaptureFrame
        {
            Width = 2,
            Height = 1,
            Stride = 8,
            Bgra = new byte[] { 1, 2, 3, 255, 5, 6, 7, 255 }
        };
        screen.CaptureFrame = injected;
        Expect(object.ReferenceEquals(injected, screen.CaptureFullScreen()),
            "the X11 fake did not return the injected capture frame");

        screen.Dispose();
        Expect(!screen.IsConnected, "disposing the X11 fake left it connected");
    }

    private static void Kylin_X11FactoryIsNullOffLinux()
    {
        if (!System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(
            System.Runtime.InteropServices.OSPlatform.Windows)) return;
        Expect(new KylinX11ScreenFactory().Create() == null,
            "the off-Linux X11 factory must return null; on Linux this assertion must be inverted during real-machine acceptance");
    }

    private static void Kylin_X11NativeStructLayoutsMatchLP64()
    {
        Expect(IntPtr.Size == 8, "the LP64 native layout pins require the win-x64 test runtime");
        ExpectNativeLayout<KylinX11Screen.XrrOutputInfo>(96,
            "Timestamp:0", "Crtc:8", "Name:16", "NameLen:24", "MmWidth:32", "MmHeight:40",
            "Connection:48", "SubpixelOrder:50", "Ncrtc:52", "Crtcs:56", "Nclone:64",
            "Clones:72", "Nmode:80", "Npreferred:84", "Modes:88");
        ExpectNativeFieldType<KylinX11Screen.XrrOutputInfo>("Connection", typeof(ushort));
        ExpectNativeFieldType<KylinX11Screen.XrrOutputInfo>("SubpixelOrder", typeof(ushort));
        ExpectNativeFieldType<KylinX11Screen.XrrOutputInfo>("NameLen", typeof(int));

        ExpectNativeLayout<KylinX11Screen.XrrCrtcInfo>(64,
            "Timestamp:0", "X:8", "Y:12", "Width:16", "Height:20", "Mode:24",
            "Rotation:32", "OutputCount:36", "Outputs:40", "Rotations:48", "Possible:56");
        ExpectNativeFieldType<KylinX11Screen.XrrCrtcInfo>("Rotation", typeof(ushort));
        ExpectNativeFieldType<KylinX11Screen.XrrCrtcInfo>("Rotations", typeof(ushort));

        ExpectNativeLayout<KylinX11Screen.XrrScreenResources>(80,
            "Timestamp:0", "ConfigTimestamp:8", "CrtcCount:16", "Crtcs:24", "OutputCount:32",
            "Outputs:40", "ModeCount:48", "Modes:56", "MinWidth:64", "MinHeight:68",
            "MaxWidth:72", "MaxHeight:76");
        ExpectNativeLayout<KylinX11Screen.XSetWindowAttributes>(112,
            "BackgroundPixmap:0", "BackgroundPixel:8", "BorderPixmap:16", "BorderPixel:24",
            "BitGravity:32", "WinGravity:36", "BackingStore:40", "BackingPlanes:48",
            "BackingPixel:56", "SaveUnder:64", "EventMask:72", "DoNotPropagateMask:80",
            "OverrideRedirect:88", "Colormap:96", "Cursor:104");
        ExpectNativeLayout<KylinX11Screen.XVisualInfo>(64,
            "Visual:0", "VisualId:8", "Screen:16", "Depth:20", "Class:24", "RedMask:32",
            "GreenMask:40", "BlueMask:48", "ColormapSize:56", "BitsPerRgb:60");
        ExpectNativeLayout<KylinX11Screen.XImage>(136,
            "Width:0", "Height:4", "XOffset:8", "Format:12", "Data:16", "ByteOrder:24",
            "BitmapUnit:28", "BitmapBitOrder:32", "BitmapPad:36", "Depth:40", "BytesPerLine:44",
            "BitsPerPixel:48", "RedMask:56", "GreenMask:64", "BlueMask:72", "Obdata:80",
            "CreateImage:88", "DestroyImage:96", "GetPixel:104", "PutPixel:112",
            "SubImage:120", "AddPixel:128");
        ExpectNativeLayout<KylinX11Screen.XEvent>(192,
            "Type:0", "Owner:32", "Requestor:40", "Selection:48", "Target:56", "Property:64");
        ExpectNativeLayout<KylinX11Screen.XErrorEvent>(40,
            "Type:0", "Display:8", "ResourceId:16", "Serial:24", "ErrorCode:32",
            "RequestCode:33", "MinorCode:34");
        ExpectNativeLayout<KylinX11Screen.XRenderColor>(8, "Red:0", "Green:2", "Blue:4", "Alpha:6");
        ExpectNativeLayout<KylinX11Screen.XftColor>(16, "Pixel:0", "Color:8");
        ExpectNativeLayout<KylinX11Screen.XTransform>(36,
            "M00:0", "M01:4", "M02:8", "M10:12", "M11:16", "M12:20",
            "M20:24", "M21:28", "M22:32");
        ExpectNativeLayout<KylinX11Screen.XGlyphInfo>(12,
            "Width:0", "Height:2", "X:4", "Y:6", "XOff:8", "YOff:10");
        ExpectNativeLayout<KylinX11Screen.XRectangle>(8, "X:0", "Y:2", "Width:4", "Height:6");
    }

    private static void Kylin_X11FailureReasonSurvivesDisconnectAndDispose()
    {
        KylinX11Screen screen = new KylinX11Screen();
        Expect(screen.FailureReason == "", "a new X11 screen did not start with an empty failure reason");
        string missingXauthority = Path.Combine(Path.GetTempPath(), "NetGuardKylinTests",
            Guid.NewGuid().ToString("N"), "missing-Xauthority");
        KylinX11Session session = screen.Connect(":0", missingXauthority);
        Expect(!session.Connected && session.FailureReason == "xauth-unreadable",
            "the missing Xauthority fixture did not produce the expected connection failure");
        Expect(screen.FailureReason == "xauth-unreadable",
            "the connection failure was not readable from the screen");
        screen.Present(null);
        Expect(screen.FailureReason == "xauth-unreadable",
            "an unconnected Present cleared the last failure before the daemon could read it");
        screen.Dispose();
        Expect(screen.FailureReason == "xauth-unreadable",
            "Dispose erased the last X11 failure reason");
    }

    private static void Kylin_X11NativeErrorAndCompositorWiring()
    {
        Type type = typeof(KylinX11Screen);
        ExpectNativeImport(type, "XSetErrorHandler", "libX11.so.6");
        ExpectNativeImport(type, "XGetSelectionOwner", "libX11.so.6");
        ExpectNativeImport(type, "XInternAtom", "libX11.so.6");
        ExpectNativeImport(type, "XDestroyImage", "libX11.so.6");
        FieldInfo dispatcher = type.GetField("ErrorDispatcher", BindingFlags.Static | BindingFlags.NonPublic);
        Expect(dispatcher != null && dispatcher.IsInitOnly && typeof(Delegate).IsAssignableFrom(dispatcher.FieldType),
            "the Xlib error delegate must be pinned in a static readonly field");
        Expect(dispatcher.GetValue(null) != null, "the pinned Xlib error delegate was not initialized");

        KylinX11Screen screen = new KylinX11Screen();
        object error = new KylinX11Screen.XErrorEvent { ErrorCode = 9, Serial = 456 };
        MethodInfo record = type.GetMethod("RecordXError", BindingFlags.Instance | BindingFlags.NonPublic);
        Expect(record != null, "the per-display Xlib error recorder is missing");
        record.Invoke(screen, new object[] { error });
        Expect(screen.FailureReason == "x11-error-9-serial-456",
            "the Xlib error code and serial were not surfaced through FailureReason: " + screen.FailureReason);
        screen.Dispose();
        Expect(screen.FailureReason == "x11-error-9-serial-456",
            "closing an errored display erased its protocol failure");
    }

    private static void Kylin_X11NativeFrameOutputTargeting()
    {
        KylinX11Output left = new KylinX11Output { Name = "LVDS-1" };
        KylinX11Output right = new KylinX11Output { Name = "HDMI-1" };
        KylinVisualFrame frame = new KylinVisualFrame { Commands = new KylinDrawCommand[0] };
        Expect(KylinX11Screen.ShouldDrawOutput(frame, left),
            "a frame without OutputName did not preserve broadcast semantics");
        Expect(KylinX11Screen.ShouldDrawOutput(null, left),
            "a null frame did not preserve the existing clear/broadcast path");
        frame.OutputName = "";
        Expect(KylinX11Screen.ShouldDrawOutput(frame, right),
            "an empty OutputName did not broadcast to every output");
        frame.OutputName = "HDMI-1";
        Expect(!KylinX11Screen.ShouldDrawOutput(frame, left)
            && KylinX11Screen.ShouldDrawOutput(frame, right),
            "a targeted frame did not select exactly its matching output");
        frame.OutputName = "hdmi-1";
        Expect(!KylinX11Screen.ShouldDrawOutput(frame, right),
            "output targeting must remain ordinal and case-sensitive");
    }

    private static void Kylin_KvLinesParseDuplicatesLastWins()
    {
        IDictionary<string, string> kv;
        bool parsed = KylinVisualSpec.TryParseKvLines(
            " Key =first\nwithout-equals\nKey=second=with=equals\nkey=lower\n", out kv);
        Expect(parsed, "valid KV lines were rejected");
        Expect(kv.Count == 2, "KV parsing did not preserve Ordinal key distinction");
        Expect(kv["Key"] == "second=with=equals",
            "a duplicate key did not use its last value or was not split at the first equals sign");
        Expect(kv["key"] == "lower" && !kv.ContainsKey("KEY"),
            "KV keys were not trimmed or were not compared with Ordinal semantics");

        IDictionary<string, string> empty;
        Expect(KylinVisualSpec.TryParseKvLines("", out empty) && empty.Count == 0,
            "empty KV text did not produce an empty dictionary");
    }

    private static void Kylin_VisualSpecParsesWhitelistedKeysWithClamps()
    {
        IDictionary<string, string> kv = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            { "template", "user={username}" },
            { "dept", "研发一组" },
            { "time_format", "HH:mm:ss" },
            { "font_family", "Noto Sans CJK SC" },
            { "opacity", "33" },
            { "font_size", "17" },
            { "badge_font_size", "21" },
            { "is_bold", "1" },
            { "color_rgb", "1,2,3" },
            { "spacing_x", "120" },
            { "spacing_y", "90" },
            { "angle", "-30" },
            { "line_spacing", "1.25" },
            { "tile_offset_x", "-20" },
            { "tile_offset_y", "30" },
            { "wm_outline", "1" },
            { "wm_outline_width", "4" },
            { "wm_outline_alpha", "200" },
            { "wm_outline_color_rgb", "4,5,6" },
            { "adaptive_color", "0" },
            { "adaptive_strength", "37" }
        };
        KylinVisualSpec spec;
        Expect(KylinVisualSpec.TryFromKv(kv, out spec), "a valid visual spec was rejected");
        Expect(spec.Template == "user={username}" && spec.Dept == "研发一组",
            "template or department was not parsed");
        Expect(spec.TimeFormat == "HH:mm:ss" && spec.FontFamily == "Noto Sans CJK SC",
            "time format or font family was not parsed");
        Expect(spec.Opacity == 33 && spec.FontSize == 17 && spec.Bold,
            "opacity, font size, or bold was not parsed; badge_font_size must have no destination");
        Expect(spec.ColorR == 1 && spec.ColorG == 2 && spec.ColorB == 3,
            "color_rgb channels were not parsed");
        Expect(spec.SpacingX == 120 && spec.SpacingY == 90 && spec.Angle == -30,
            "spacing or angle was not parsed");
        Expect(spec.TileOffsetX == -20 && spec.TileOffsetY == 30 && spec.LineSpacing == 1.25,
            "tile offsets or line spacing were not parsed");
        Expect(spec.Outline && spec.OutlineWidth == 4 && spec.OutlineAlpha == 200,
            "outline enable, width, or alpha was not parsed");
        Expect(spec.OutlineR == 4 && spec.OutlineG == 5 && spec.OutlineB == 6,
            "wm_outline_color_rgb channels were not parsed");
        Expect(!spec.AdaptiveColor && spec.AdaptiveStrength == 37,
            "adaptive color settings were not parsed for storage");

        IDictionary<string, string> overrides;
        Expect(KylinVisualSpec.TryParseKvLines(
            "opacity=3\n" +
            "spacing_x=900\n" +
            "angle=90\n" +
            "line_spacing=3.0\n" +
            "color_rgb=1,2\n" +
            "wm_outline=2\n" +
            "unknown_key=99\n" +
            "watch_opacity=200\n" +
            "watch_state=ready\n", out overrides), "override KV text was rejected");
        Expect(KylinVisualSpec.TryFromKv(overrides, out spec), "visual overrides were rejected");
        Expect(spec.Opacity == 8, "a valid low opacity was not raised to the visibility floor");
        Expect(spec.SpacingX == 380 && spec.Angle == -22 && spec.LineSpacing == 1.45,
            "out-of-range spacing, angle, or line spacing did not fall back to baseline");
        Expect(spec.ColorR == 120 && spec.ColorG == 120 && spec.ColorB == 120 && !spec.Outline,
            "malformed RGB or boolean values did not fall back to baseline");
        Expect(spec.Template == "{username} | {dept} | {ip} | {time}" && spec.FontSize == 13,
            "unknown or watch_-prefixed keys changed the visual baseline");

        KylinVisualSpec nullSpec = new KylinVisualSpec();
        Expect(!KylinVisualSpec.TryFromKv(null, out nullSpec),
            "a null KV dictionary was accepted");
    }

    private static void Kylin_VisualSpecBaselineDefaultsMirrorWindowsSafeBaseline()
    {
        KylinVisualSpec spec = KylinVisualSpec.BaselineDefaults();
        Expect(spec.Template == "{username} | {dept} | {ip} | {time}",
            "baseline template differs from the Windows safe baseline");
        Expect(spec.Dept == "核心业务研发部" && spec.TimeFormat == "yyyy-MM-dd HH:mm",
            "baseline department or time format differs from the Windows safe baseline");
        Expect(spec.FontFamily == "", "baseline font family must select the implementation default chain");
        Expect(spec.Opacity == 22 && spec.FontSize == 13 && !spec.Bold,
            "baseline opacity, font size, or bold flag differs from the Windows safe baseline");
        Expect(spec.ColorR == 120 && spec.ColorG == 120 && spec.ColorB == 120,
            "baseline watermark RGB differs from the Windows safe baseline");
        Expect(spec.SpacingX == 380 && spec.SpacingY == 240 && spec.Angle == -22,
            "baseline spacing or angle differs from the Windows safe baseline");
        Expect(spec.TileOffsetX == -100 && spec.TileOffsetY == 40,
            "baseline tile offsets differ from the Windows safe baseline");
        Expect(spec.LineSpacing == 1.45, "baseline line spacing differs from the Windows safe baseline");
        Expect(!spec.Outline && spec.OutlineWidth == 0 && spec.OutlineAlpha == 0,
            "baseline outline flag, width, or alpha differs from the Windows safe baseline");
        Expect(spec.OutlineR == 0 && spec.OutlineG == 0 && spec.OutlineB == 0,
            "empty baseline outline RGB must map to zero channels");
        Expect(spec.AdaptiveColor && spec.AdaptiveStrength == 80,
            "baseline adaptive color settings differ from the Windows safe baseline");
    }

    private static void Kylin_TilePlannerCoversOutputOnGrid()
    {
        KylinVisualSpec spec = KylinVisualSpec.BaselineDefaults();
        spec.AdaptiveColor = false;
        KylinX11Output output = new KylinX11Output { Name = "HDMI-1", Width = 800, Height = 600 };
        KylinPageIdentity page = new KylinPageIdentity { Username = "alice", Dept = "研发一组", Ip = "10.0.0.8" };
        KylinVisualFrame frame = KylinTilePlanner.Plan(spec, output, page,
            new DateTime(2026, 12, 15, 9, 7, 0),
            delegate(KylinRect rect) { throw new Exception("non-adaptive planning sampled luminance"); });

        const int minimumColumns = 3; // ceil((800 + 100) / 380)
        const int minimumRows = 3;    // ceil((600 - 40) / 240)
        Expect(frame.Commands.Count >= minimumColumns * minimumRows,
            "the tile grid did not cover the output including the negative-offset leading column");
        Expect(frame.Commands.Count == 9, "the exact 800x600 baseline grid did not contain nine commands");
        int[] expectedX = new int[] { -100, 280, 660, -100, 280, 660, -100, 280, 660 };
        int[] expectedY = new int[] { 40, 40, 40, 280, 280, 280, 520, 520, 520 };
        for (int i = 0; i < frame.Commands.Count; i++)
        {
            Expect(frame.Commands[i].X == expectedX[i] && frame.Commands[i].Y == expectedY[i],
                "row-major tile coordinates or spacing differ at command " + i);
            Expect(frame.Commands[i].R == 120 && frame.Commands[i].G == 120 && frame.Commands[i].B == 120,
                "non-adaptive planning did not preserve the configured color at command " + i);
            Expect(frame.Commands[i].Alpha == 22 && frame.Commands[i].AngleDegrees == -22
                && frame.Commands[i].FontSize == 13 && !frame.Commands[i].Bold,
                "visual style fields were not forwarded at command " + i);
        }
        Expect(frame.Commands[0].X < 0 && frame.Commands[1].X - frame.Commands[0].X == 380,
            "the negative first column was clipped or the horizontal step changed");
        Expect(frame.Commands[0].Y == 40 && frame.Commands[3].Y - frame.Commands[0].Y == 240,
            "the first row or vertical step differs from the pinned grid");
    }

    private static void Kylin_TilePlannerSubstitutesPlaceholders()
    {
        KylinVisualSpec spec = KylinVisualSpec.BaselineDefaults();
        spec.Template = "u={username};d={dept};i={ip};t={time};unknown={unknown}";
        spec.TimeFormat = "yyyy-MM-dd HH:mm:ss";
        spec.FontFamily = "Noto Sans CJK SC";
        spec.AdaptiveColor = false;
        spec.TileOffsetX = 0;
        spec.TileOffsetY = 0;
        KylinPageIdentity page = new KylinPageIdentity { Username = "alice", Dept = "研发一组", Ip = "10.20.30.40" };
        KylinVisualFrame frame = KylinTilePlanner.Plan(spec,
            new KylinX11Output { Width = 100, Height = 100 }, page,
            new DateTime(2026, 12, 15, 9, 7, 5), null);

        Expect(frame.Commands.Count == 1, "the single-tile placeholder fixture produced the wrong command count");
        Expect(frame.Commands[0].Text == "u=alice;d=研发一组;i=10.20.30.40;t=2026-12-15 09:07:05;unknown={unknown}",
            "known placeholders, invariant fixed time, or unknown-placeholder preservation differs");
        Expect(frame.Commands[0].FontFamily == "Noto Sans CJK SC",
            "the configured font family was not passed through verbatim");
    }

    private static void Kylin_X11RotationSourceTransformAnchorsEachTile()
    {
        // The XTransform must be a renderproto SOURCE transform mapping destination
        // pixel geometry back to the source pixmap (renderproto.txt §SetPictureTransform:
        // "The transform maps from destination pixel geometry back to the source pixel
        // geometry"), with the tile's own (X, Y) as the rotation anchor. The test applies
        // each pinned matrix with double math, mirroring the server's fixed-point
        // sampling within one pixel. Coordinates passed to the sampler are relative to
        // the destination composite box origin, matching XRenderComposite semantics.
        Func<XTransformShim, double, double, double[]> apply = delegate(XTransformShim t, double x, double y)
        {
            return new double[]
            {
                t.M00 / 65536.0 * x + t.M01 / 65536.0 * y + t.M02 / 65536.0,
                t.M10 / 65536.0 * x + t.M11 / 65536.0 * y + t.M12 / 65536.0
            };
        };

        // Identity angle: the anchor samples the pen, everything else translates 1:1.
        XTransformShim zero = Shim(KylinX11Screen.RotationTransform(0, 5, 7, 2, 1, 0, 0));
        Expect(zero.M00 == 65536 && zero.M01 == 0 && zero.M02 == -196608
            && zero.M10 == 0 && zero.M11 == 65536 && zero.M12 == -393216
            && zero.M20 == 0 && zero.M21 == 0 && zero.M22 == 65536,
            "the angle-0 source transform is not the anchor-to-pen translation");
        double[] sampled = apply(zero, 5, 7);
        Expect(Math.Abs(sampled[0] - 2) < 1e-6 && Math.Abs(sampled[1] - 1) < 1e-6,
            "the angle-0 transform does not map the anchor onto the pen");

        // The draw-command contract pins angles to -45..45; RotationTransform must clamp
        // the same way. The 45-degree matrix is pinned slot-by-slot against the same
        // fixed-point rounding, with the geometry identities checked below.
        XTransformShim clamped = Shim(KylinX11Screen.RotationTransform(90, 100, 50, 8, 6, 90, 40));
        XTransformShim quarter = Shim(KylinX11Screen.RotationTransform(45, 100, 50, 8, 6, 90, 40));
        Expect(clamped.M00 == quarter.M00 && clamped.M01 == quarter.M01 && clamped.M02 == quarter.M02
            && clamped.M10 == quarter.M10 && clamped.M11 == quarter.M11 && clamped.M12 == quarter.M12
            && clamped.M20 == quarter.M20 && clamped.M21 == quarter.M21 && clamped.M22 == quarter.M22,
            "RotationTransform did not clamp the angle to the -45..45 contract");
        double radians45 = 45 * Math.PI / 180.0;
        double cos45 = Math.Cos(radians45);
        double sin45 = Math.Sin(radians45);
        Func<double, int> fixedPin = delegate(double value)
        {
            return (int)Math.Round(value * 65536.0, MidpointRounding.AwayFromZero);
        };
        Expect(quarter.M00 == fixedPin(cos45) && quarter.M01 == fixedPin(sin45)
            && quarter.M10 == fixedPin(-sin45) && quarter.M11 == fixedPin(cos45)
            && quarter.M20 == 0 && quarter.M21 == 0 && quarter.M22 == 65536,
            "the 45-degree source transform does not hold cos/sin in the rotation slots");
        Expect(quarter.M02 == fixedPin(8 + cos45 * (90 - 100) + sin45 * (40 - 50))
            && quarter.M12 == fixedPin(6 - sin45 * (90 - 100) + cos45 * (40 - 50)),
            "the 45-degree source transform translation does not compose anchor and pen offsets");
        sampled = apply(quarter, 10, 10);
        Expect(Math.Abs(sampled[0] - 8) < 1e-3 && Math.Abs(sampled[1] - 6) < 1e-3,
            "the 45-degree transform does not map the anchor onto the pen");
        sampled = apply(quarter, 10 + 2 * cos45, 10 + 2 * sin45);
        Expect(Math.Abs(sampled[0] - 10) < 1e-3 && Math.Abs(sampled[1] - 6) < 1e-3,
            "the 45-degree transform does not rotate source-right onto destination-down");

        // Baseline -22 degrees with the actual product flow: the composite box comes from
        // the anchored RotatedBounds of the unrotated tile box, and the anchor still
        // samples the pen.
        int pad = 46;
        int boxWidth = 400;
        int boxHeight = 60;
        KylinX11Screen.XRectangle bounds = KylinX11Screen.RotatedBounds(200 - pad, 100 - pad,
            boxWidth, boxHeight, -22, 200, 100);
        XTransformShim baseline = Shim(KylinX11Screen.RotationTransform(-22, 200, 100,
            10, 10, bounds.X, bounds.Y));
        Expect(baseline.M20 == 0 && baseline.M21 == 0 && baseline.M22 == 65536,
            "the -22-degree transform is not an affine renderproto source transform");
        double linear = (baseline.M00 / 65536.0) * (baseline.M00 / 65536.0)
            + (baseline.M01 / 65536.0) * (baseline.M01 / 65536.0);
        Expect(Math.Abs(linear - 1.0) < 1e-4,
            "the -22-degree transform linear part is not a pure rotation");
        sampled = apply(baseline, 200 - bounds.X, 100 - bounds.Y);
        Expect(Math.Abs(sampled[0] - 10) < 1e-3 && Math.Abs(sampled[1] - 10) < 1e-3,
            "the -22-degree transform does not map the anchor onto the pen");
        // The destination box is the bounding box of the rotated tile, so every pixmap
        // corner must land inside it; the box corners themselves may sample outside the
        // pixmap (transparent margin) and that is correct repeat-None behavior.
        int[] px = new int[] { -pad, boxWidth - pad, boxWidth - pad, -pad };
        int[] py = new int[] { -pad, -pad, boxHeight - pad, boxHeight - pad };
        for (int i = 0; i < 4; i++)
        {
            double dx = 200 + px[i] * Math.Cos(-22 * Math.PI / 180.0) - py[i] * Math.Sin(-22 * Math.PI / 180.0);
            double dy = 100 + px[i] * Math.Sin(-22 * Math.PI / 180.0) + py[i] * Math.Cos(-22 * Math.PI / 180.0);
            Expect(dx >= bounds.X - 1 && dx <= bounds.X + bounds.Width + 1
                && dy >= bounds.Y - 1 && dy <= bounds.Y + bounds.Height + 1,
                "pixmap corner " + i + " landed outside the destination composite box");
        }

        // The anchored RotatedBounds must equal the bounding box of the rotated pixmap
        // corners, so the depth-24 shape covers exactly what the composite paints.
        double minX = double.MaxValue, minY = double.MaxValue;
        double maxX = double.MinValue, maxY = double.MinValue;
        double radians = -22 * Math.PI / 180.0;
        double cos = Math.Cos(radians);
        double sin = Math.Sin(radians);
        for (int i = 0; i < 4; i++)
        {
            double rx = px[i] * cos - py[i] * sin;
            double ry = px[i] * sin + py[i] * cos;
            minX = Math.Min(minX, rx); maxX = Math.Max(maxX, rx);
            minY = Math.Min(minY, ry); maxY = Math.Max(maxY, ry);
        }
        Expect(Math.Abs(bounds.X - (200 + Math.Floor(minX))) <= 1
            && Math.Abs(bounds.Y - (100 + Math.Floor(minY))) <= 1
            && Math.Abs(bounds.X + bounds.Width - (200 + Math.Ceiling(maxX))) <= 1
            && Math.Abs(bounds.Y + bounds.Height - (100 + Math.Ceiling(maxY))) <= 1,
            "the anchored rotated bounds do not match the rotated pixmap box");

        // Angle 0 keeps the unrotated box unchanged regardless of the anchor.
        KylinX11Screen.XRectangle straight = KylinX11Screen.RotatedBounds(10, 20, 30, 40, 0, 7, 9);
        Expect(straight.X == 10 && straight.Y == 20 && straight.Width == 30 && straight.Height == 40,
            "an angle-0 anchored rotated bounds changed the unrotated box");
    }

    private static XTransformShim Shim(KylinX11Screen.XTransform transform)
    {
        return new XTransformShim
        {
            M00 = transform.M00, M01 = transform.M01, M02 = transform.M02,
            M10 = transform.M10, M11 = transform.M11, M12 = transform.M12,
            M20 = transform.M20, M21 = transform.M21, M22 = transform.M22
        };
    }

    internal sealed class XTransformShim
    {
        internal int M00, M01, M02;
        internal int M10, M11, M12;
        internal int M20, M21, M22;
    }

    private static void Kylin_X11TileSourceLayoutPadsInkBox()
    {
        KylinDrawCommand command = new KylinDrawCommand
        {
            Text = "NetGuard 麒麟",
            FontSize = 13,
            OutlineWidth = 4
        };
        KylinX11Screen.XGlyphInfo extents = new KylinX11Screen.XGlyphInfo
        {
            Width = 80, Height = 17, X = 1, Y = 13, XOff = 100, YOff = 0
        };
        KylinX11Screen.KylinTileSourceLayout layout;
        Expect(KylinX11Screen.TryTileSourceLayout(command, extents, out layout),
            "a normal tile source layout was rejected");
        Expect(layout.Pad == 17 && layout.PenX == 17 && layout.PenY == 17,
            "the tile source layout pen is not padded by size+outline");
        Expect(layout.Width == 100 + 2 * 17 && layout.Height == 17 + 2 * 17,
            "the tile source layout does not pad the ink box with the TextBounds margin");
        // Ink top = pen + size - extents.Y must stay inside the pixmap.
        Expect(layout.PenY + 13 - extents.Y >= 0 && layout.PenY + 13 - extents.Y + extents.Height <= layout.Height,
            "the tile source layout cannot contain the rasterized ink");

        KylinX11Screen.XGlyphInfo blank = new KylinX11Screen.XGlyphInfo();
        KylinX11Screen.KylinTileSourceLayout blankLayout;
        Expect(KylinX11Screen.TryTileSourceLayout(command, blank, out blankLayout),
            "a zero-extent ink box did not produce a padded blank tile");
        Expect(blankLayout.Width == 2 * blankLayout.Pad && blankLayout.Height == 2 * blankLayout.Pad
            && blankLayout.PenX == blankLayout.Pad && blankLayout.PenY == blankLayout.Pad,
            "the blank tile layout did not stay inside its padding");
        KylinX11Screen.KylinTileSourceLayout rejected;
        command.Text = "";
        Expect(!KylinX11Screen.TryTileSourceLayout(command, blank, out rejected)
            && rejected == null,
            "an empty tile text did not fail closed");
        command.OutlineWidth = 99;
        Expect(!KylinX11Screen.TryTileSourceLayout(command, new KylinX11Screen.XGlyphInfo
        {
            Width = 0, Height = 0, XOff = 32767, YOff = 0, X = 0, Y = 0
        }, out rejected),
            "an oversized tile pixmap request did not fail closed");
    }

    private static void Kylin_TilePlannerAdaptiveColorBuckets()
    {
        KylinVisualSpec spec = KylinVisualSpec.BaselineDefaults();
        spec.TileOffsetX = 0;
        spec.TileOffsetY = 0;
        spec.SpacingX = 100;
        spec.SpacingY = 100;
        spec.ColorR = 10;
        spec.ColorG = 20;
        spec.ColorB = 30;
        spec.Outline = true;
        spec.OutlineWidth = 4;
        spec.OutlineAlpha = 200;
        spec.OutlineR = 4;
        spec.OutlineG = 5;
        spec.OutlineB = 6;
        FakeX11Screen screen = new FakeX11Screen();
        screen.Connect(":0", "/home/alice/.Xauthority");
        screen.LuminanceQueue.Enqueue(60);
        screen.LuminanceQueue.Enqueue(200);

        KylinVisualFrame frame = KylinTilePlanner.Plan(spec,
            new KylinX11Output { Width = 200, Height = 100 },
            new KylinPageIdentity { Username = "alice", Dept = "研发一组", Ip = "10.0.0.8" },
            new DateTime(2026, 12, 15, 9, 7, 0), screen.SampleLuminance);

        Expect(frame.Commands.Count == 2 && screen.LuminanceQueue.Count == 0,
            "adaptive planning did not sample exactly once per tile");
        Expect(frame.Commands[0].R == 255 && frame.Commands[0].G == 255 && frame.Commands[0].B == 255,
            "luminance below 128 did not select white text");
        Expect(frame.Commands[1].R == 10 && frame.Commands[1].G == 20 && frame.Commands[1].B == 30,
            "luminance at or above 128 did not select the configured color");
        for (int i = 0; i < frame.Commands.Count; i++)
        {
            Expect(frame.Commands[i].OutlineWidth == 4 && frame.Commands[i].OutlineAlpha == 200
                && frame.Commands[i].OutlineR == 4 && frame.Commands[i].OutlineG == 5 && frame.Commands[i].OutlineB == 6,
                "adaptive color did not preserve the configured outline at command " + i);
        }
        screen.Dispose();
    }

    private static void Kylin_TilePlannerEmptyIdentityUsesDash()
    {
        KylinVisualSpec spec = KylinVisualSpec.BaselineDefaults();
        spec.Template = "{username}";
        spec.AdaptiveColor = false;
        spec.TileOffsetX = 0;
        spec.TileOffsetY = 0;
        KylinVisualFrame frame = KylinTilePlanner.Plan(spec,
            new KylinX11Output { Width = 100, Height = 100 },
            new KylinPageIdentity { Username = null, Dept = "研发一组", Ip = "10.0.0.8" },
            new DateTime(2026, 12, 15, 9, 7, 0), null);

        Expect(frame.Commands.Count == 1 && frame.Commands[0].Text == "-",
            "a null identity value did not become the dash placeholder");
    }

    private static void Kylin_TilePlannerGoldenBaselineCommandSequence()
    {
        KylinVisualSpec spec = KylinVisualSpec.BaselineDefaults();
        KylinPageIdentity page = new KylinPageIdentity { Username = "alice", Dept = "核心业务研发部", Ip = "10.20.30.40" };
        FakeX11Screen screen = new FakeX11Screen();
        screen.Connect(":0", "/home/alice/.Xauthority");
        int[] luminance = new int[] { 60, 200, 60, 200, 60, 200, 60, 200, 60 };
        for (int i = 0; i < luminance.Length; i++) screen.LuminanceQueue.Enqueue(luminance[i]);

        KylinVisualFrame frame = KylinTilePlanner.Plan(spec,
            new KylinX11Output { Name = "LVDS-1", Width = 800, Height = 600 }, page,
            new DateTime(2026, 12, 15, 9, 7, 0), screen.SampleLuminance);

        const string expectedText = "alice | 核心业务研发部 | 10.20.30.40 | 2026-12-15 09:07";
        int[] expectedX = new int[] { -100, 280, 660, -100, 280, 660, -100, 280, 660 };
        int[] expectedY = new int[] { 40, 40, 40, 280, 280, 280, 520, 520, 520 };
        int[] expectedRgb = new int[] { 255, 120, 255, 120, 255, 120, 255, 120, 255 };
        Expect(frame.Commands.Count == 9, "the baseline golden command count changed");
        for (int i = 0; i < frame.Commands.Count; i++)
        {
            KylinDrawCommand command = frame.Commands[i];
            Expect(command.X == expectedX[i] && command.Y == expectedY[i],
                "the baseline golden coordinates changed at command " + i);
            Expect(command.Text == expectedText, "the baseline golden text changed at command " + i);
            Expect(command.R == expectedRgb[i] && command.G == expectedRgb[i] && command.B == expectedRgb[i],
                "the baseline golden adaptive color changed at command " + i);
            Expect(command.FontFamily == "", "the baseline golden font fallback changed at command " + i);
            Expect(command.Alpha == 22 && command.FontSize == 13 && !command.Bold
                && command.AngleDegrees == -22 && command.OutlineWidth == 0 && command.OutlineAlpha == 0
                && command.OutlineR == 0 && command.OutlineG == 0 && command.OutlineB == 0,
                "the baseline golden style fields changed at command " + i);
        }
        Expect(screen.LuminanceQueue.Count == 0, "the baseline golden did not consume one sample per command");
        screen.Dispose();
    }

    private static void Kylin_ServerEndpointParsesHostPortOnly()
    {
        using (IsolatedInstall install = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinServerEndpointFileSource source = new KylinServerEndpointFileSource(store);
            string path = Path.Combine(store.MachineConfigRoot, "server.conf");

            // Missing file is "unconfigured", not an error.
            Expect(source.TryRead() == null, "missing server.conf must read as null");

            Directory.CreateDirectory(store.MachineConfigRoot);
            File.WriteAllText(path, "20.8.254.1:8888\n");
            Expect(source.TryRead() == "20.8.254.1:8888", "valid host:port must parse");

            string[] invalid = new string[]
            {
                "http://x:80",
                "x :80",
                "x:0",
                "x:70000",
                "x",
                "",
                "   ",
                "a:1\nb:2",
                "x/y:80",
                ":80",
                "x:",
                "x:abc",
                "x:80:90",
            };
            for (int i = 0; i < invalid.Length; i++)
            {
                File.WriteAllText(path, invalid[i]);
                Expect(source.TryRead() == null,
                    "invalid server.conf must read as null: '" + invalid[i] + "'");
            }
        }
    }

    private static void Kylin_EndpointToUrlPrefixesHttp()
    {
        Expect(KylinEndpointUrl.ToUrlBase("20.8.254.1:8888") == "http://20.8.254.1:8888",
            "ToUrlBase must prefix http://");
        Expect(KylinEndpointUrl.ToUrlBase(null) == null, "ToUrlBase(null) must be null");
    }

    private static KylinEvidencePolicy EvidencePolicyWith(string key, string value)
    {
        return KylinEvidencePolicy.FromKv(new Dictionary<string, string> { { key, value } });
    }

    private static void ExpectEvidencePolicy(KylinEvidencePolicy actual, string screenshotPolicy,
        bool vaultOn, int vaultMaxMb, int vaultDays, bool forensicFetchOn, bool autoSyncOn,
        string context)
    {
        Expect(actual != null, context + ": policy was null");
        Expect(actual.ScreenshotPolicy == screenshotPolicy, context + ": screenshot policy was "
            + actual.ScreenshotPolicy + " instead of " + screenshotPolicy);
        Expect(actual.VaultOn == vaultOn, context + ": shot_vault mismatch");
        Expect(actual.VaultMaxMb == vaultMaxMb, context + ": shot_vault_max_mb was "
            + actual.VaultMaxMb + " instead of " + vaultMaxMb);
        Expect(actual.VaultDays == vaultDays, context + ": shot_vault_days was "
            + actual.VaultDays + " instead of " + vaultDays);
        Expect(actual.ForensicFetchOn == forensicFetchOn, context + ": forensic_fetch mismatch");
        Expect(actual.AutoSyncOn == autoSyncOn, context + ": shot_auto_sync mismatch");
    }

    private static void Kylin_EvidencePolicyMirrorsWindowsKeysAndDefaults()
    {
        ExpectEvidencePolicy(KylinEvidencePolicy.FromKv(new Dictionary<string, string>()),
            "audit", true, 512, 90, true, false, "empty KV defaults");
        ExpectEvidencePolicy(KylinEvidencePolicy.FromKv(null),
            "audit", true, 512, 90, true, false, "null KV defaults");

        string[] screenshotValues = new string[] { "block", "audit", "watermark", "allow", "BLOCK", "deny", "", null };
        string[] screenshotExpected = new string[] { "block", "audit", "watermark", "allow", "block", "audit", "audit", "audit" };
        for (int i = 0; i < screenshotValues.Length; i++)
            Expect(EvidencePolicyWith("screenshot_policy", screenshotValues[i]).ScreenshotPolicy == screenshotExpected[i],
                "screenshot_policy value at matrix index " + i + " was not mirrored");

        Expect(EvidencePolicyWith("anti_capture", "1").ScreenshotPolicy == "block",
            "anti_capture=1 did not map to block");
        Expect(EvidencePolicyWith("anti_capture", "0").ScreenshotPolicy == "audit",
            "anti_capture=0 did not map to audit");
        Expect(EvidencePolicyWith("anti_capture", "true").ScreenshotPolicy == "block",
            "anti_capture=true did not mirror Guard's block mapping");
        Expect(KylinEvidencePolicy.FromKv(new Dictionary<string, string>
        {
            { "anti_capture", "1" }, { "screenshot_policy", "allow" }
        }).ScreenshotPolicy == "allow", "an explicit valid screenshot_policy did not override anti_capture");
        Expect(KylinEvidencePolicy.FromKv(new Dictionary<string, string>
        {
            { "screenshot_policy", "invalid" }, { "anti_capture", "1" }
        }).ScreenshotPolicy == "block", "an invalid screenshot_policy incorrectly suppressed anti_capture");

        string[] vaultOff = new string[] { "off", "0", "false", "no", "OFF", "FALSE" };
        for (int i = 0; i < vaultOff.Length; i++)
            Expect(!EvidencePolicyWith("shot_vault", vaultOff[i]).VaultOn,
                "shot_vault off value at matrix index " + i + " stayed enabled");
        string[] vaultOn = new string[] { "on", "1", "true", "yes", "invalid", "", null };
        for (int i = 0; i < vaultOn.Length; i++)
            Expect(EvidencePolicyWith("shot_vault", vaultOn[i]).VaultOn,
                "shot_vault default-on value at matrix index " + i + " was disabled");

        int[] validMaxMb = new int[] { 50, 512, 10240 };
        for (int i = 0; i < validMaxMb.Length; i++)
            Expect(EvidencePolicyWith("shot_vault_max_mb", validMaxMb[i].ToString(CultureInfo.InvariantCulture)).VaultMaxMb == validMaxMb[i],
                "valid shot_vault_max_mb at matrix index " + i + " was rejected");
        string[] invalidMaxMb = new string[] { "49", "10241", "-1", "abc", "", null };
        for (int i = 0; i < invalidMaxMb.Length; i++)
            Expect(EvidencePolicyWith("shot_vault_max_mb", invalidMaxMb[i]).VaultMaxMb == 512,
                "out-of-range/invalid shot_vault_max_mb at matrix index " + i + " did not retain 512");

        int[] validDays = new int[] { 0, 90, 3650 };
        for (int i = 0; i < validDays.Length; i++)
            Expect(EvidencePolicyWith("shot_vault_days", validDays[i].ToString(CultureInfo.InvariantCulture)).VaultDays == validDays[i],
                "valid shot_vault_days at matrix index " + i + " was rejected");
        string[] invalidDays = new string[] { "-1", "3651", "abc", "", null };
        for (int i = 0; i < invalidDays.Length; i++)
            Expect(EvidencePolicyWith("shot_vault_days", invalidDays[i]).VaultDays == 90,
                "out-of-range/invalid shot_vault_days at matrix index " + i + " did not retain 90");

        string[] forensicOff = new string[] { "off", "0", "false", "OFF", "FALSE" };
        for (int i = 0; i < forensicOff.Length; i++)
            Expect(!EvidencePolicyWith("forensic_fetch", forensicOff[i]).ForensicFetchOn,
                "forensic_fetch off value at matrix index " + i + " stayed enabled");
        string[] forensicOn = new string[] { "on", "1", "true", "no", "invalid", "", null };
        for (int i = 0; i < forensicOn.Length; i++)
            Expect(EvidencePolicyWith("forensic_fetch", forensicOn[i]).ForensicFetchOn,
                "forensic_fetch default-on value at matrix index " + i + " was disabled");

        string[] autoSyncOn = new string[] { "on", "1", "true", "ON", "TRUE" };
        for (int i = 0; i < autoSyncOn.Length; i++)
            Expect(EvidencePolicyWith("shot_auto_sync", autoSyncOn[i]).AutoSyncOn,
                "shot_auto_sync on value at matrix index " + i + " stayed disabled");
        string[] autoSyncOff = new string[] { "off", "0", "false", "no", "invalid", "", null };
        for (int i = 0; i < autoSyncOff.Length; i++)
            Expect(!EvidencePolicyWith("shot_auto_sync", autoSyncOff[i]).AutoSyncOn,
                "shot_auto_sync off value at matrix index " + i + " was enabled");
    }

    private static void Kylin_EvidencePolicySafeBaselineForced()
    {
        ExpectEvidencePolicy(KylinEvidencePolicy.SafeBaselineForced(),
            "block", true, 512, 90, true, false, "SafeBaseline forced policy");
    }

    private static void Kylin_EvidencePolicyMissingBakedHashDisablesCapture()
    {
        MethodInfo gate = typeof(KylinWatermarkDaemon).GetMethod("EvidenceCaptureEnabled",
            BindingFlags.Static | BindingFlags.NonPublic);
        Expect(gate != null, "the daemon has no evidence capture gate");
        KylinEvidencePolicy audit = KylinEvidencePolicy.FromKv(new Dictionary<string, string>());
        KylinEvidencePolicy allow = EvidencePolicyWith("screenshot_policy", "allow");
        Expect(!(bool)gate.Invoke(null, new object[] { audit, "" }),
            "an empty baked uninstall hash did not disable evidence capture");
        Expect(!(bool)gate.Invoke(null, new object[] { audit, null }),
            "a missing baked uninstall hash did not disable evidence capture");
        Expect((bool)gate.Invoke(null, new object[] { audit, "baked-hash" }),
            "audit evidence capture was disabled with a baked key");
        Expect(!(bool)gate.Invoke(null, new object[] { allow, "baked-hash" }),
            "screenshot_policy=allow did not disable evidence capture");
    }

    private static void Kylin_DaemonBaselineUsesSafeBaselineForcedPolicy()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SavePolicy("screenshot_policy=allow\nshot_vault=off\nshot_vault_max_mb=50\nshot_vault_days=0\n");
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(alice, alice), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore());
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() => screen.Frames.Count >= 1,
                        "the unprovisioned daemon did not draw its SafeBaseline frame");
                }
            });
            Expect(screen.Frames[0].Commands.Count > 0
                && screen.Frames[0].Commands[0].Text.IndexOf(" | ", StringComparison.Ordinal) >= 0,
                "the daemon did not use BaselineDefaults for its baseline frame");
            // The resolved policy is consumed per tick as a local (the dead _evidencePolicy
            // field was removed in the final fix wave), so the forced-baseline resolution
            // is pinned on the resolver: SafeBaseline text must always resolve to
            // SafeBaselineForced regardless of what the durable policy file contains.
            MethodInfo resolve = typeof(KylinWatermarkDaemon).GetMethod("ResolveEvidencePolicy",
                BindingFlags.Static | BindingFlags.NonPublic);
            Expect(resolve != null, "the daemon has no evidence policy resolution");
            object[] resolveArgs = new object[] { KylinPolicyStore.SafeBaseline, null };
            KylinEvidencePolicy forced = resolve.Invoke(null, resolveArgs) as KylinEvidencePolicy;
            ExpectEvidencePolicy(forced, "block", true, 512, 90, true, false, "daemon SafeBaseline policy");
        }
    }

    private static void Kylin_DaemonScrubHappensBeforeDefaultStoreConstruction()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            string oldDestination = Environment.GetEnvironmentVariable("NG_INSTALL_DEST");
            string oldUi = Environment.GetEnvironmentVariable("NG_INSTALL_UI");
            try
            {
                Environment.SetEnvironmentVariable("NG_INSTALL_DEST", isolated.InstallRoot);
                Environment.SetEnvironmentVariable("NG_INSTALL_UI", isolated.InstallRoot);
                KylinPolicyStore store = KylinWatermarkDaemon.CreateDefaultStore();
                Expect(Environment.GetEnvironmentVariable("NG_INSTALL_ROOT") == null
                    && Environment.GetEnvironmentVariable("NG_INSTALL_DEST") == null
                    && Environment.GetEnvironmentVariable("NG_INSTALL_UI") == null,
                    "CreateDefaultStore did not scrub every inherited install override");
                Expect(!IsWithin(store.MachineConfigRoot, isolated.InstallRoot),
                    "CreateDefaultStore constructed its machine root before scrubbing NG_INSTALL_ROOT");
            }
            finally
            {
                Environment.SetEnvironmentVariable("NG_INSTALL_DEST", oldDestination);
                Environment.SetEnvironmentVariable("NG_INSTALL_UI", oldUi);
            }
        }
    }

    private static void Kylin_DaemonOfflineColdStartDrawsCachedPolicy()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText());
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(RepeatedSessions(alice, 20));
            FakeX11Screen screen = DaemonScreen();
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            WithDaemonTiming(() =>
            {
                KylinWatermarkDaemon.DefaultRedrawMs = 60000;
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource("kylin.test:8888"), transports, sessions,
                    new FakeLoginPageResolver(), new FakeX11ScreenFactory(screen),
                    line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => screen.Frames.Count >= 1 && transports.Transport.Calls.Count >= 1,
                        "the offline cold start did not draw and begin its fake watch");
                    transports.Transport.Fire(0, WatchV1CompletionKind.NetworkFailure);
                    run.WaitUntil(() => screen.Frames.Count >= 2 && transports.Transport.Calls.Count >= 2,
                        "a NetworkFailure did not redraw and retry under the injected backoff");
                }
            });
            Expect(screen.Frames.Count >= 2 && screen.Frames[0].Commands.Count > 0,
                "the cached cold-start policy produced no draw commands");
            for (int i = 0; i < screen.Frames[0].Commands.Count; i++)
                Expect(screen.Frames[0].Commands[i].Text == "alice"
                    && screen.Frames[0].Commands[i].Text.IndexOf(" | ", StringComparison.Ordinal) < 0,
                    "the first offline frame did not use the cached {username} policy");
            for (int i = 0; i < screen.Frames[1].Commands.Count; i++)
                Expect(screen.Frames[1].Commands[i].Text == "alice"
                    && screen.Frames[1].Commands[i].Text.IndexOf(" | ", StringComparison.Ordinal) < 0,
                    "a NetworkFailure replaced the displayed cached policy with the baseline");
        }
    }

    private static void Kylin_DaemonCorruptCacheFallsClosedToBaselineDefaults()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy("garbage");
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                    new FakeLoginSessionSource(alice, alice), new FakeLoginPageResolver(),
                    new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => screen.Frames.Count >= 1,
                        "a corrupt cache did not reach the baseline draw path");
                }
            });
            KylinVisualFrame frame = screen.Frames[0];
            Expect(frame.Commands.Count >= 4, "the corrupt-cache baseline frame is incomplete");
            Expect(frame.Commands[0].R == 120 && frame.Commands[0].G == 120 && frame.Commands[0].B == 120
                && frame.Commands[0].Alpha == 22 && frame.Commands[0].FontSize == 13
                && frame.Commands[0].AngleDegrees == -22,
                "the corrupt-cache frame did not use BaselineDefaults visual fields");
            Expect(frame.Commands[1].X - frame.Commands[0].X == 380
                && frame.Commands[3].Y - frame.Commands[0].Y == 240,
                "the corrupt-cache frame did not use baseline tile spacing");
            Expect(frame.Commands[0].Text.IndexOf(" | ", StringComparison.Ordinal) >= 0,
                "the corrupt-cache frame did not use the baseline template");
        }
    }

    private static void Kylin_DaemonNoCredentialStillDrawsBaseline()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource("kylin.test:8888"), new ScriptedWatchTransportFactory(),
                    new FakeLoginSessionSource(alice, alice), new FakeLoginPageResolver(),
                    new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => screen.Frames.Count >= 1,
                        "an unprovisioned daemon did not draw its baseline");
                }
            });
            Expect(screen.Frames[0].Commands.Count > 0
                && screen.Frames[0].Commands[0].Text.IndexOf(" | ", StringComparison.Ordinal) >= 0,
                "the no-credential frame did not use BaselineDefaults");
        }
    }

    private static void Kylin_DaemonStaleCompletionSchedulesNextWatch()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(RepeatedSessions(alice, 20));
            FakeX11Screen screen = DaemonScreen();
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            WithDaemonTiming(() =>
            {
                KylinWatermarkDaemon.DefaultRedrawMs = 60000;
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource("kylin.test:8888"), transports, sessions,
                    new FakeLoginPageResolver(), new FakeX11ScreenFactory(screen),
                    line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => transports.Transport.Calls.Count >= 1,
                        "the stale-completion fixture did not start its first watch");
                    transports.Transport.FireNotCurrent(0, WatchV1CompletionKind.NetworkFailure);
                    run.WaitUntil(() => transports.Transport.Calls.Count >= 2,
                        "a stale completion retired the attempt without scheduling the next watch");
                }
            });
        }
    }

    private static void Kylin_DaemonSessionSwitchRedrawsWithNewIdentity()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            KylinLoginSession bob = LoginSession("8", 1002, 1002, "bob");
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(alice, alice, bob, bob);
            FakeX11Screen screen = DaemonScreen();
            MemoryIdentityStore identities = new MemoryIdentityStore();
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                    sessions, new FakeLoginPageResolver(), new FakeX11ScreenFactory(screen),
                    line => { }, identities)))
                {
                    run.WaitUntil(() => identities.SaveCount == 2 && screen.Frames.Count >= 2,
                        "the alice-to-bob switch did not redraw and advance the identity fence twice");
                }
            });
            Expect(screen.Frames[0].Commands[0].Text.StartsWith("alice", StringComparison.Ordinal)
                && screen.Frames[1].Commands[0].Text.StartsWith("bob", StringComparison.Ordinal),
                "the second session frame did not use bob's identity");
            Expect(identities.SaveCount == 2, "the session switch did not persist exactly two identity fences");
        }
    }

    private static void Kylin_DaemonFramesCarryOutputName()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            screen.ConnectOutputs = new KylinX11Output[]
            {
                new KylinX11Output { Name = "LVDS-1", X = 0, Y = 0, Width = 800, Height = 600 },
                new KylinX11Output { Name = "HDMI-1", X = 800, Y = 0, Width = 800, Height = 600 }
            };
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                    new FakeLoginSessionSource(alice, alice), new FakeLoginPageResolver(),
                    new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => screen.Frames.Count >= 2,
                        "two connected outputs did not each receive a planned frame");
                }
            });
            Expect(screen.Frames[0].OutputName == "LVDS-1"
                && screen.Frames[1].OutputName == "HDMI-1",
                "daemon frames did not carry their planned output targets");
        }
    }

    private static void Kylin_DaemonSessionGoneClosesScreen()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                    new FakeLoginSessionSource(alice, alice, KylinLoginSession.NoActiveSession),
                    new FakeLoginPageResolver(), new FakeX11ScreenFactory(screen),
                    line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => screen.DisposeCount >= 1 && !screen.IsConnected,
                        "a resolved no-active session did not dispose and disconnect the overlay");
                }
            });
        }
    }

    private static void ExpectDaemonDegradedSentinel(string reason, KylinLoginSession session,
        FakeLoginPageResolver pages, IX11Screen screen, bool provisioned, string evidenceKeyHash)
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            if (provisioned)
            {
                SaveWatchTestCredential(store);
                store.SavePolicy(CanonicalPolicyText());
            }
            List<string> logs = new List<string>();
            string expected = "NG-KYLIN daemon degraded " + reason;
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                    new FakeLoginSessionSource(RepeatedSessions(session, 40)), pages,
                    new FakeX11ScreenFactory(screen), line => { lock (logs) logs.Add(line); },
                    new MemoryIdentityStore(), null, null, null, null, () => evidenceKeyHash)))
                {
                    run.WaitUntil(() =>
                    {
                        lock (logs) return logs.Contains(expected);
                    }, "the daemon did not emit the exact degraded sentinel for " + reason);
                }
            });
            lock (logs)
                Expect(logs.Contains(expected), "degraded log text differed for " + reason);
        }
    }

    private static void Kylin_DaemonEmitsDegradedSentinels()
    {
        ExpectDaemonDegradedSentinel("endpoint-missing", LoginSession("7", 1000, 1001),
            new FakeLoginPageResolver(), DaemonScreen(), true, "baked");
        ExpectDaemonDegradedSentinel("multi-graphical-session",
            new KylinLoginSession { HasActiveSession = false, NoActiveReason = "multi-graphical-session" },
            new FakeLoginPageResolver(), DaemonScreen(), false, "baked");
        ExpectDaemonDegradedSentinel("wayland-session",
            new KylinLoginSession { HasActiveSession = false, NoActiveReason = "wayland-session" },
            new FakeLoginPageResolver(), DaemonScreen(), false, "baked");
        FakeLoginPageResolver unresolved = new FakeLoginPageResolver();
        unresolved.Result.Resolved = false;
        ExpectDaemonDegradedSentinel("xauth-unreadable", LoginSession("7", 1000, 1001),
            unresolved, DaemonScreen(), false, "baked");
        FakeX11Screen displayFailure = DaemonScreen();
        displayFailure.ConnectFailureReason = "display-open-failed";
        ExpectDaemonDegradedSentinel("display-open-failed", LoginSession("7", 1000, 1001),
            new FakeLoginPageResolver(), displayFailure, false, "baked");

        if (!OperatingSystem.IsLinux())
        {
            // With no xauth file to open, the real Windows DllNotFound path must not be
            // mislabeled x11-unavailable. Linux uses the deterministic fake below.
            FakeLoginPageResolver noXauthority = new FakeLoginPageResolver();
            noXauthority.Result.XauthorityPath = "";
            ExpectDaemonDegradedSentinel("x11-libs-missing", LoginSession("7", 1000, 1001),
                noXauthority, new KylinX11Screen(), false, "baked");
        }
        else
        {
            FakeX11Screen libraryFailure = DaemonScreen();
            libraryFailure.ConnectFailureReason = "x11-libs-missing";
            ExpectDaemonDegradedSentinel("x11-libs-missing", LoginSession("7", 1000, 1001),
                new FakeLoginPageResolver(), libraryFailure, false, "baked");
        }

        FakeX11Screen fontFailure = DaemonScreen();
        fontFailure.ConnectFailureReason = "font-missing";
        ExpectDaemonDegradedSentinel("font-missing", LoginSession("7", 1000, 1001),
            new FakeLoginPageResolver(), fontFailure, false, "baked");
        ExpectDaemonDegradedSentinel("evidence-key-missing", LoginSession("7", 1000, 1001),
            new FakeLoginPageResolver(), DaemonScreen(), false, "");
    }

    private static void Kylin_DaemonEmitsActiveSentinelWithPolicyRev()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText());
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            List<string> logs = new List<string>();
            const string expected = "NG-KYLIN daemon active user=alice policy=pol-default-01 rev=41";
            WithDaemonTiming(() =>
            {
                KylinWatermarkDaemon.DefaultRedrawMs = 60000;
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource("kylin.test:8888"), new ScriptedWatchTransportFactory(),
                    new FakeLoginSessionSource(RepeatedSessions(alice, 100)), new FakeLoginPageResolver(),
                    new FakeX11ScreenFactory(screen), line => { lock (logs) logs.Add(line); },
                    new MemoryIdentityStore())))
                {
                    run.WaitUntil(() =>
                    {
                        lock (logs) return logs.Contains(expected);
                    }, "a successful policy draw did not emit its active policy/rev sentinel");
                }
            });
            lock (logs)
                Expect(logs.Contains(expected), "the active sentinel username, policy id or rev differed");
        }
    }

    private static void Kylin_DaemonEndpointMissingSkipsWatchLogsSentinel()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            ScriptedWatchTransportFactory transports = new ScriptedWatchTransportFactory();
            FakeX11Screen screen = DaemonScreen();
            List<string> logs = new List<string>();
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), transports,
                    new FakeLoginSessionSource(alice, alice), new FakeLoginPageResolver(),
                    new FakeX11ScreenFactory(screen), line => { lock (logs) logs.Add(line); },
                    new MemoryIdentityStore())))
                {
                    run.WaitUntil(() =>
                    {
                        lock (logs) return logs.Exists(line => line.IndexOf("endpoint-missing", StringComparison.Ordinal) >= 0);
                    }, "a missing endpoint did not emit its degraded sentinel");
                }
            });
            Expect(transports.CreateCount == 0, "a missing endpoint still created a watch transport");
        }
    }

    private static void Kylin_DaemonRaisesPeriodically()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(RepeatedSessions(alice, 3));
            FakeX11Screen screen = DaemonScreen();
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(DaemonForTest(store,
                    new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                    sessions, new FakeLoginPageResolver(), new FakeX11ScreenFactory(screen),
                    line => { }, new MemoryIdentityStore())))
                {
                    run.WaitUntil(() => screen.RaiseCount >= 2,
                        "two daemon ticks did not raise the overlay at least twice");
                }
            });
        }
    }

    private static void Kylin_DaemonIoErrorHandlerRecordsAndReturns()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            FakeX11Screen screen = DaemonScreen();
            List<string> logs = new List<string>();
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), logs.Add, new MemoryIdentityStore());
            Type type = typeof(KylinWatermarkDaemon);
            FieldInfo screenField = type.GetField("_screen", BindingFlags.Instance | BindingFlags.NonPublic);
            FieldInfo listenerField = type.GetField("_ioListener", BindingFlags.Static | BindingFlags.NonPublic);
            MethodInfo onIoError = type.GetMethod("OnIoError", BindingFlags.Instance | BindingFlags.NonPublic);
            MethodInfo dispatch = type.GetMethod("DispatchIoError", BindingFlags.Static | BindingFlags.NonPublic);
            Expect(screenField != null && listenerField != null && onIoError != null && dispatch != null,
                "the fatal X11 I/O handler reflection seam is incomplete");
            screenField.SetValue(daemon, screen);
            object previousListener = listenerField.GetValue(null);
            Action listener = (Action)Delegate.CreateDelegate(typeof(Action), daemon, onIoError);
            listenerField.SetValue(null, listener);
            try
            {
                object returned;
                try { returned = dispatch.Invoke(null, new object[] { IntPtr.Zero }); }
                catch (TargetInvocationException ex)
                {
                    throw new Exception("the fatal X11 I/O callback threw across its seam", ex.InnerException);
                }
                Expect(returned is int && (int)returned == 0,
                    "the fatal X11 I/O callback did not return normally to Xlib");
            }
            finally
            {
                listenerField.SetValue(null, previousListener);
            }
            Expect(logs.Count == 1 && logs[0] == "NG-KYLIN daemon degraded x11-connection-lost",
                "the fatal X11 I/O callback did not record its connection-lost reason");
            Expect(screen.DisposeCount == 0,
                "the fatal X11 I/O callback attempted an impossible managed reconnect/teardown");
        }
    }

    private static void Kylin_X11LibraryProbeReportsMissingAndClosesHandles()
    {
        MethodInfo parameterless = typeof(KylinX11Screen).GetMethod("ProbeLibraries",
            BindingFlags.Static | BindingFlags.NonPublic, null, Type.EmptyTypes, null);
        MethodInfo injected = typeof(KylinX11Screen).GetMethod("ProbeLibraries",
            BindingFlags.Static | BindingFlags.NonPublic, null,
            new Type[] { typeof(Func<string, IntPtr>), typeof(Action<IntPtr>) }, null);
        Expect(parameterless != null && injected != null,
            "the real six-library probe or its deterministic loader seam is missing");

        if (!OperatingSystem.IsLinux())
            Expect((string)parameterless.Invoke(null, null) == "n/a-linux-only",
                "the X11 library probe did not remain Linux-only off Linux");

        string[] expectedLibraries = new string[]
        {
            "libX11.so.6", "libXext.so.6", "libXrandr.so.2",
            "libXrender.so.1", "libXft.so.2", "libfontconfig.so.1"
        };
        List<string> attempts = new List<string>();
        List<IntPtr> freed = new List<IntPtr>();
        Func<string, IntPtr> loadAll = delegate(string name)
        {
            attempts.Add(name);
            return new IntPtr(attempts.Count);
        };
        Action<IntPtr> free = delegate(IntPtr handle) { freed.Add(handle); };
        string status = (string)injected.Invoke(null, new object[] { loadAll, free });
        Expect(status == "loaded", "six successfully loaded libraries did not report loaded: " + status);
        Expect(attempts.Count == expectedLibraries.Length && freed.Count == expectedLibraries.Length,
            "the successful probe did not load and close exactly six libraries");
        for (int i = 0; i < expectedLibraries.Length; i++)
        {
            Expect(attempts[i] == expectedLibraries[i], "library probe order/name differed at index " + i);
            Expect(freed[i] == new IntPtr(i + 1), "a successful library handle was not closed at index " + i);
        }

        attempts.Clear();
        freed.Clear();
        Func<string, IntPtr> missingXrandr = delegate(string name)
        {
            attempts.Add(name);
            return name == "libXrandr.so.2" ? IntPtr.Zero : new IntPtr(attempts.Count);
        };
        status = (string)injected.Invoke(null, new object[] { missingXrandr, free });
        Expect(status == "missing:libXrandr.so.2",
            "a missing library did not produce its exact missing:<name> status: " + status);
        Expect(attempts.Count == 3 && freed.Count == 2,
            "a missing library did not stop the probe or leaked earlier handles");
        Expect(freed[0] == new IntPtr(1) && freed[1] == new IntPtr(2),
            "the failure path did not close both handles opened before the missing library");
    }

    private static void Kylin_CaptureTriggerAllowNeverFires()
    {
        KylinCaptureTrigger trigger = new KylinCaptureTrigger("allow");
        DateTime now = new DateTime(2026, 12, 15, 10, 0, 0);
        Expect(!trigger.ShouldCapture(true, "sha-a", now),
            "allow policy captured a clipboard image");
        Expect(!trigger.ShouldCapture(true, "sha-b", now.AddSeconds(31)),
            "allow policy captured a different clipboard image");
        string ignored;
        Expect(!trigger.TryDequeue(out ignored),
            "allow policy queued capture work");
    }

    private static void Kylin_CaptureTriggerSameShaSuppressedWithinThirtySeconds()
    {
        KylinCaptureTrigger trigger = new KylinCaptureTrigger("audit");
        DateTime now = new DateTime(2026, 12, 15, 10, 0, 0);
        Expect(trigger.ShouldCapture(true, "sha-a", now),
            "the first clipboard image did not trigger capture");
        Expect(!trigger.ShouldCapture(true, "sha-a", now.AddSeconds(29)),
            "the same image SHA was not suppressed inside the 30-second window");
        Expect(trigger.ShouldCapture(true, "sha-a", now.AddSeconds(31)),
            "the same image SHA remained suppressed after the 30-second window");
    }

    private static void Kylin_CaptureTriggerDifferentShaCapturesImmediately()
    {
        KylinCaptureTrigger trigger = new KylinCaptureTrigger("block");
        DateTime now = new DateTime(2026, 12, 15, 10, 0, 0);
        Expect(trigger.ShouldCapture(true, "sha-a", now),
            "the first clipboard image did not trigger capture");
        Expect(trigger.ShouldCapture(true, "sha-b", now),
            "a different image SHA was incorrectly throttled");
    }

    private static void Kylin_CaptureTriggerQueueCapsAtFour()
    {
        KylinCaptureTrigger trigger = new KylinCaptureTrigger("watermark");
        DateTime now = new DateTime(2026, 12, 15, 10, 0, 0);
        for (int i = 1; i <= 5; i++)
        {
            Expect(trigger.ShouldCapture(true, "sha-" + i.ToString(CultureInfo.InvariantCulture), now),
                "a unique clipboard image did not enter the capture queue");
        }

        List<string> dequeued = new List<string>();
        string imageSha;
        while (trigger.TryDequeue(out imageSha)) dequeued.Add(imageSha);
        Expect(dequeued.Count == 4, "the capture queue did not retain exactly four entries");
        Expect(dequeued[0] == "sha-2" && dequeued[1] == "sha-3"
            && dequeued[2] == "sha-4" && dequeued[3] == "sha-5",
            "the capture queue did not drop its oldest entry first");
        Expect(!trigger.TryDequeue(out imageSha), "the drained capture queue still contained work");
    }

    private static void Kylin_CaptureShaMatchesManagedSha256()
    {
        byte[] png = Encoding.UTF8.GetBytes("NetGuard-Kylin-Clipboard-v1");
        byte[] hash;
        using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
        {
            hash = sha.ComputeHash(png);
        }
        string expected = BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        Expect(KylinCaptureSha.Sha256Hex(png) == expected,
            "capture SHA-256 output diverged from the managed lowercase hexadecimal hash");
    }

    private static void Kylin_PngEncodeRoundTripsPixelsThroughDeflate()
    {
        byte[] bgra = new byte[]
        {
            3, 2, 1, 255, 30, 20, 10, 128,
            60, 50, 40, 0, 90, 80, 70, 255
        };
        byte[] png = KylinPng.Encode(2, 2, bgra, 8);
        byte[] signature = new byte[] { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a };
        for (int i = 0; i < signature.Length; i++)
            Expect(png[i] == signature[i], "the PNG signature differs at byte " + i);

        byte[] idat = null;
        bool sawIend = false;
        int offset = 8;
        while (offset < png.Length)
        {
            int length = ReadBigEndianInt32(png, offset);
            string type = Encoding.ASCII.GetString(png, offset + 4, 4);
            Expect(length >= 0 && offset + 12 + length <= png.Length, "a PNG chunk exceeds the encoded buffer");
            if (type == "IHDR")
            {
                Expect(length == 13, "IHDR does not contain exactly 13 bytes");
                Expect(ReadBigEndianInt32(png, offset + 8) == 2
                    && ReadBigEndianInt32(png, offset + 12) == 2, "IHDR width/height mismatch");
                Expect(png[offset + 16] == 8 && png[offset + 17] == 2
                    && png[offset + 18] == 0 && png[offset + 19] == 0 && png[offset + 20] == 0,
                    "IHDR is not 8-bit truecolor RGB with standard compression/filter/interlace");
            }
            else if (type == "IDAT")
            {
                idat = new byte[length];
                Array.Copy(png, offset + 8, idat, 0, length);
            }
            else if (type == "IEND") sawIend = true;
            offset += 12 + length;
        }
        Expect(idat != null && idat.Length > 6 && sawIend, "PNG IDAT or IEND is missing");

        byte[] expected = new byte[]
        {
            0, 1, 2, 3, 10, 20, 30,
            0, 40, 50, 60, 70, 80, 90
        };
        byte[] actual;
        using (MemoryStream compressed = new MemoryStream(idat, 2, idat.Length - 6, false))
        using (DeflateStream deflate = new DeflateStream(compressed, CompressionMode.Decompress))
        using (MemoryStream raw = new MemoryStream())
        {
            deflate.CopyTo(raw);
            actual = raw.ToArray();
        }
        Expect(SameBytes(actual, expected), "Deflate-decoded filter/RGB rows do not match the BGRA source pixels");
        uint expectedAdler = Adler32(expected);
        uint actualAdler = ((uint)idat[idat.Length - 4] << 24)
            | ((uint)idat[idat.Length - 3] << 16)
            | ((uint)idat[idat.Length - 2] << 8) | idat[idat.Length - 1];
        Expect(actualAdler == expectedAdler, "the zlib Adler-32 trailer does not match the uncompressed scanlines");
    }

    private static void Kylin_VaultWritesNgsEnvelopeAtDatePath()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            FakePosixPermissions permissions = new FakePosixPermissions();
            DateTime now = new DateTime(2026, 1, 2, 3, 4, 5);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, permissions,
                () => now, () => new byte[] { 0xab, 0xcd });
            byte[] png = new byte[] { 0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4 };
            byte[] key = EvidenceCrypto.DeriveKey("Kylin vault path test key");
            string relative = vault.Store(png, key, now);
            Expect(relative == "vault\\2026\\01\\02\\NG_20260102_030405_abcd.ngs",
                "the vault relative path is not lowercase vault\\yyyy\\MM\\dd with an invariant timestamp: " + relative);
            string fullPath = VaultPath(store, relative);
            Expect(File.Exists(fullPath), "Store did not create the dated .ngs file");
            byte[] envelope = File.ReadAllBytes(fullPath);
            Expect(Encoding.ASCII.GetString(envelope, 0, 5) == "NGSV1", "the vault file lacks the NGSV1 magic");
            string error;
            byte[] decrypted = EvidenceCrypto.Decrypt(envelope, key, out error);
            Expect(decrypted != null && error == "" && SameBytes(decrypted, png),
                "the NGSV1 envelope did not decrypt and gunzip to the original PNG: " + error);
            Expect(permissions.Requests.Exists(request => request.Path == fullPath && request.Mode == 384),
                "the vault file did not receive POSIX mode 0600");
        }
    }

    private static void Kylin_VaultPruneByDaysThenQuota()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            DateTime now = new DateTime(2026, 1, 5, 0, 0, 0);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            byte[] key = EvidenceCrypto.DeriveKey("Kylin vault prune test key");
            byte[] payload = new byte[600000];
            new Random(12345).NextBytes(payload);
            string[] paths = new string[4];
            for (int i = 0; i < paths.Length; i++)
            {
                DateTime written = new DateTime(2026, 1, i + 1, 0, 0, 0);
                paths[i] = VaultPath(store, vault.Store(payload, key, written));
                File.SetLastWriteTime(paths[i], written);
            }

            vault.Prune(new KylinEvidencePolicy { VaultDays = 2, VaultMaxMb = 512 });
            Expect(!File.Exists(paths[0]) && !File.Exists(paths[1])
                && File.Exists(paths[2]) && File.Exists(paths[3]),
                "retention-days pruning did not delete exactly the files older than the cutoff");

            vault.Prune(new KylinEvidencePolicy { VaultDays = 0, VaultMaxMb = 1 });
            Expect(!File.Exists(paths[2]) && File.Exists(paths[3]),
                "quota pruning did not delete the oldest remaining date directory first");
            Expect(!Directory.Exists(Path.GetDirectoryName(paths[2])),
                "quota pruning left the emptied oldest date directory behind");
            long remaining = 0;
            string[] files = VaultFiles(store);
            for (int i = 0; i < files.Length; i++) remaining += new FileInfo(files[i]).Length;
            Expect(remaining <= 1024L * 1024L, "quota pruning left more than 1 MB in the vault");
        }
    }

    private static void Kylin_DaemonCapturePipelineWritesVaultEntry()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=audit\n");
            DateTime now = new DateTime(2026, 12, 15, 9, 7, 0);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            byte[] bgra = new byte[]
            {
                3, 2, 1, 255, 30, 20, 10, 255,
                60, 50, 40, 255, 90, 80, 70, 255
            };
            screen.CaptureFrame = new KylinCaptureFrame { Width = 2, Height = 2, Stride = 8, Bgra = bgra };
            KylinX11Capture capture = new KylinX11Capture(screen);
            FakeClipboard clipboard = new FakeClipboard(false, true);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(RepeatedSessions(alice, 100)), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore(),
                capture, vault, clipboard, () => now);
            WithDaemonTiming(() =>
            {
                KylinWatermarkDaemon.DefaultRedrawMs = 60000;
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() => VaultFiles(store).Length == 1 && clipboard.CallCount >= 2,
                        "the false-to-true clipboard edge did not produce one end-to-end vault entry");
                }
            });
            string[] files = VaultFiles(store);
            Expect(files.Length == 1, "the daemon pipeline did not leave exactly one .ngs file");
            byte[] expectedPng = KylinPng.Encode(2, 2, bgra, 8);
            string error;
            byte[] decrypted = EvidenceCrypto.Decrypt(File.ReadAllBytes(files[0]), KylinEvidenceKeys.VaultKey(), out error);
            Expect(decrypted != null && SameBytes(decrypted, expectedPng),
                "the daemon vault entry did not decrypt to the capture engine's PNG: " + error);

            FieldInfo triggerField = typeof(KylinWatermarkDaemon).GetField("_captureTrigger",
                BindingFlags.Instance | BindingFlags.NonPublic);
            Expect(triggerField != null, "the daemon did not retain its capture trigger");
            object trigger = triggerField.GetValue(daemon);
            FieldInfo lastSha = trigger.GetType().GetField("_lastSha", BindingFlags.Instance | BindingFlags.NonPublic);
            FieldInfo pending = trigger.GetType().GetField("_pending", BindingFlags.Instance | BindingFlags.NonPublic);
            Expect(lastSha != null && (string)lastSha.GetValue(trigger) == KylinCaptureSha.Sha256Hex(expectedPng),
                "the trigger SHA does not correspond to the vaulted PNG");
            Expect(pending != null && ((Queue<string>)pending.GetValue(trigger)).Count == 0,
                "the daemon stored the capture without draining its trigger queue");
        }
    }

    private static void Kylin_DaemonAllowPolicySkipsCaptureAndVault()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=allow\n");
            DateTime now = new DateTime(2026, 12, 15, 9, 7, 0);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            screen.CaptureFrame = new KylinCaptureFrame
            {
                Width = 1, Height = 1, Stride = 4, Bgra = new byte[] { 3, 2, 1, 255 }
            };
            RecordingCaptureEngine capture = new RecordingCaptureEngine(new KylinX11Capture(screen));
            FakeClipboard clipboard = new FakeClipboard { HasImage = true };
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(RepeatedSessions(alice, 100)), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore(),
                capture, vault, clipboard, () => now);
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(daemon))
                    run.WaitUntil(() => screen.RaiseCount >= 4, "the allow-policy daemon did not complete several ticks");
            });
            Expect(capture.CallCount == 0 && clipboard.CallCount == 0 && VaultFiles(store).Length == 0,
                "screenshot_policy=allow did not produce zero clipboard probes, captures and vault entries");
        }
    }

    private static void Kylin_DaemonVaultOffSkipsCaptureAndVault()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=audit\nshot_vault=off\n");
            DateTime now = new DateTime(2026, 12, 15, 9, 7, 0);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            screen.CaptureFrame = new KylinCaptureFrame
            {
                Width = 1, Height = 1, Stride = 4, Bgra = new byte[] { 3, 2, 1, 255 }
            };
            RecordingCaptureEngine capture = new RecordingCaptureEngine(new KylinX11Capture(screen));
            FakeClipboard clipboard = new FakeClipboard { HasImage = true };
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(RepeatedSessions(alice, 100)), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore(),
                capture, vault, clipboard, () => now);
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(daemon))
                    run.WaitUntil(() => screen.RaiseCount >= 4, "the vault-off daemon did not complete several ticks");
            });
            Expect(capture.CallCount == 0 && clipboard.CallCount == 0 && VaultFiles(store).Length == 0,
                "shot_vault=off did not disable clipboard probing, capture and vault writes");
        }
    }

    private static void Kylin_DaemonPolicyChangesGateCaptureEveryTick()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=audit\n");
            DateTime now = new DateTime(2026, 12, 15, 9, 7, 0);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            screen.CaptureFrame = new KylinCaptureFrame
            {
                Width = 1, Height = 1, Stride = 4, Bgra = new byte[] { 3, 2, 1, 255 }
            };
            RecordingCaptureEngine capture = new RecordingCaptureEngine(new KylinX11Capture(screen));
            FakeClipboard clipboard = new FakeClipboard { HasImage = true };
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(RepeatedSessions(alice, 100));
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                sessions, new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore(),
                capture, vault, clipboard, () => now);
            WithDaemonTiming(() =>
            {
                KylinWatermarkDaemon.DefaultRedrawMs = 60000;
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() => VaultFiles(store).Length == 1,
                        "the audit-policy fixture did not capture its first image");
                    using (LoginReadBarrier barrier = sessions.BlockNextRead())
                    {
                        Expect(barrier.Entered.Wait(5000),
                            "the daemon did not reach the gated login read after the first capture");
                        // The previous tick is complete and the next tick is blocked before
                        // ResolvePolicyLocked. Both writes happen-before Release.Set().
                        now = now.AddSeconds(31);
                        store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=allow\n");
                        int raised = screen.RaiseCount;
                        barrier.Release.Set();
                        run.WaitUntil(() => screen.RaiseCount >= raised + 4,
                            "the daemon did not tick after the live allow-policy change");
                    }
                }
            });
            Expect(capture.CallCount == 1 && VaultFiles(store).Length == 1,
                "a policy changed to allow between redraws still permitted a throttled capture on a later tick");
        }
    }

    private static void Kylin_DaemonReplansTilesAfterOutputGeometryChange()
    {
        // F11 ruling bound: no XRandR event listening; the daemon re-reads the output set
        // every redraw, so a resolution change is picked up at the redraw cadence instead
        // of persisting a stale connect-time plan forever.
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText());
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(RepeatedSessions(alice, 100));
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                sessions, new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore());
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() => screen.Frames.Count >= 1,
                        "the daemon did not draw its first frame on the connect snapshot");
                    Expect(screen.Frames[0].OutputName == "LVDS-1",
                        "the first frame was not routed to the connect snapshot output");
                    Expect(FrameFits(screen.Frames[0], 800, 600),
                        "the first plan did not fit the connect-time 800x600 output");
                    using (LoginReadBarrier barrier = sessions.BlockNextRead())
                    {
                        Expect(barrier.Entered.Wait(5000),
                            "the daemon did not reach the gated login read before the geometry change");
                        screen.ReadOutputs = new KylinX11Output[]
                        {
                            new KylinX11Output { Name = "LVDS-1", X = 0, Y = 0, Width = 1280, Height = 1024 }
                        };
                        barrier.Release.Set();
                        run.WaitUntil(() =>
                        {
                            for (int i = screen.Frames.Count - 1; i >= 0; i--)
                            {
                                if (FrameFits(screen.Frames[i], 1280, 1024)
                                    && !FrameFits(screen.Frames[i], 800, 600))
                                    return true;
                            }
                            return false;
                        }, "the daemon did not replan tiles for the new 1280x1024 geometry");
                    }
                }
            });
        }
    }

    private static bool FrameFits(KylinVisualFrame frame, int width, int height)
    {
        if (frame == null || frame.Commands == null || frame.Commands.Count == 0) return false;
        for (int i = 0; i < frame.Commands.Count; i++)
        {
            if (frame.Commands[i].X >= width || frame.Commands[i].Y >= height) return false;
        }
        return true;
    }

    private static void Kylin_DaemonMissingEvidenceKeyDisablesPipelineEndToEnd()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=audit\n");
            DateTime now = new DateTime(2026, 12, 15, 9, 7, 0);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            screen.CaptureFrame = new KylinCaptureFrame
            {
                Width = 1, Height = 1, Stride = 4, Bgra = new byte[] { 3, 2, 1, 255 }
            };
            RecordingCaptureEngine capture = new RecordingCaptureEngine(new KylinX11Capture(screen));
            FakeClipboard clipboard = new FakeClipboard { HasImage = true };
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            List<string> logs = new List<string>();
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(RepeatedSessions(alice, 100)), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { lock (logs) logs.Add(line); }, new MemoryIdentityStore(),
                capture, vault, clipboard, () => now, () => "");
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() =>
                    {
                        lock (logs) return logs.Exists(line => line.IndexOf("evidence-key-missing", StringComparison.Ordinal) >= 0)
                            && screen.RaiseCount >= 3;
                    }, "an empty baked hash did not emit evidence-key-missing through the daemon pipeline");
                }
            });
            Expect(capture.CallCount == 0 && clipboard.CallCount == 0 && VaultFiles(store).Length == 0,
                "an empty baked evidence hash did not disable the complete capture pipeline");
        }
    }

    private static void Kylin_DaemonCapturePrecheckUsesPresenceEdgeAndThirtySeconds()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "screenshot_policy=audit\n");
            DateTime now = new DateTime(2026, 12, 15, 9, 7, 0);
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            screen.CaptureFrame = new KylinCaptureFrame
            {
                Width = 1, Height = 1, Stride = 4, Bgra = new byte[] { 3, 2, 1, 255 }
            };
            RecordingCaptureEngine capture = new RecordingCaptureEngine(new KylinX11Capture(screen));
            FakeClipboard clipboard = new FakeClipboard { HasImage = true };
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource(null), new ScriptedWatchTransportFactory(),
                new FakeLoginSessionSource(RepeatedSessions(alice, 100)), new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore(),
                capture, vault, clipboard, () => now);
            WithDaemonTiming(() =>
            {
                KylinWatermarkDaemon.DefaultRedrawMs = 60000;
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() => capture.CallCount == 1, "the initial image presence did not capture");
                    int probes = clipboard.CallCount;
                    run.WaitUntil(() => clipboard.CallCount >= probes + 2, "the continuous-image throttle did not poll");
                    Expect(capture.CallCount == 1, "a continuous image bypassed the 30-second capture pre-check");

                    now = now.AddSeconds(29);
                    probes = clipboard.CallCount;
                    run.WaitUntil(() => clipboard.CallCount >= probes + 2, "the 29-second throttle case did not poll");
                    Expect(capture.CallCount == 1, "a continuous image captured before 30 seconds elapsed");
                    now = now.AddSeconds(1);
                    run.WaitUntil(() => capture.CallCount == 2, "a continuous image did not capture at exactly 30 seconds");

                    clipboard.HasImage = false;
                    probes = clipboard.CallCount;
                    run.WaitUntil(() => clipboard.CallCount >= probes + 2, "the image-disappearance edge was not observed");
                    clipboard.HasImage = true;
                    run.WaitUntil(() => capture.CallCount == 3,
                        "a false-to-true image-presence edge did not bypass the time throttle");
                }
            });
        }
    }

    private static void Kylin_ForensicSyncUploadsCiphertextShaAndMarksSent()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            DateTime storedAt = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => storedAt, () => new byte[] { 0xab, 0xcd });
            byte[] png = new byte[] { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3 };
            string relative = vault.Store(png, KylinEvidenceKeys.VaultKey(), storedAt);
            string fullPath = VaultPath(store, relative);
            byte[] ciphertext = File.ReadAllBytes(fullPath);
            string oversized = Path.Combine(Path.GetDirectoryName(fullPath), "NG_20260102_030406_abcd.ngs");
            using (FileStream stream = File.Create(oversized)) stream.SetLength(8L * 1024 * 1024 + 1);

            DateTime now = storedAt;
            int postCount = 0;
            string observedUrl = null;
            byte[] observedBody = null;
            KylinCredential credential = new KylinCredential { DeviceId = "PC-001" };
            KylinForensicUploader uploader = new KylinForensicUploader(store, credential,
                "http://kylin.test:8888", (url, body) =>
                {
                    postCount++;
                    observedUrl = url;
                    observedBody = body;
                    return "{\"success\":true,\"id\":\"x\"}";
                }, () => now);

            uploader.SyncTick();
            Expect(postCount == 0, "the first auto-sync tick did not honor the initial jitter delay");
            now = now.AddSeconds(3601);
            uploader.SyncTick();

            byte[] hash;
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                hash = sha.ComputeHash(ciphertext);
            string expectedSha = BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            string expectedUrl = "http://kylin.test:8888/api/forensic/sync?device=PC-001&path="
                + Uri.EscapeDataString(relative) + "&sha256=" + expectedSha;
            Expect(postCount == 1, "a due auto-sync tick did not upload exactly one vault file");
            Expect(observedUrl == expectedUrl, "the upload URL/query differs from the ciphertext contract: " + observedUrl);
            Expect(SameBytes(observedBody, ciphertext), "the upload body is not the original ciphertext byte stream");
            Expect(File.Exists(fullPath + ".sent"), "a successful response did not create the adjacent .sent marker");
            string marker = File.ReadAllText(fullPath + ".sent");
            DateTimeOffset markerTime;
            Expect(DateTimeOffset.TryParse(marker, CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind, out markerTime) && markerTime.Offset == TimeSpan.Zero,
                "the .sent marker is not a round-trip UTC timestamp: " + marker);
            Expect(!File.Exists(oversized + ".sent"), "the oversized fake received a success marker");

            now = now.AddMinutes(46);
            uploader.SyncTick();
            Expect(postCount == 1, "a sent file or an oversized fake was uploaded on a later tick");
        }
    }

    private static void Kylin_ForensicSyncSurfacesOversizeSkipDiagnostic()
    {
        // An oversized ciphertext is never auto-synced; the skip must surface through the
        // LastMessage channel instead of staying silent (high-resolution devices).
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            string vaultRoot = Path.Combine(store.MachineDataRoot, "vault");
            Directory.CreateDirectory(vaultRoot);
            string oversized = Path.Combine(vaultRoot, "NG_20260102_030406_aaaa.ngs");
            using (FileStream stream = File.Create(oversized)) stream.SetLength(8L * 1024 * 1024 + 1);

            DateTime now = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            int postCount = 0;
            KylinForensicUploader uploader = new KylinForensicUploader(store,
                new KylinCredential { DeviceId = "PC-001" }, "http://kylin.test:8888",
                delegate { postCount++; return "{\"success\":true}"; }, () => now);
            uploader.SyncTick();
            now = now.AddSeconds(3601);
            uploader.SyncTick();

            Expect(postCount == 0, "an oversized ciphertext was uploaded");
            Expect(!File.Exists(oversized + ".sent"), "an oversized ciphertext received a .sent marker");
            string message = uploader.LastMessage ?? "";
            Expect(message.IndexOf("oversize", StringComparison.OrdinalIgnoreCase) >= 0
                && message.IndexOf("NG_20260102_030406_aaaa.ngs", StringComparison.Ordinal) >= 0
                && message.IndexOf("8388609", StringComparison.Ordinal) >= 0,
                "the oversize skip did not surface its path and byte length: " + message);
        }
    }

    private static void Kylin_ForensicSyncFailsClosedWithoutEndpoint()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            DateTime now = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            string fullPath = VaultPath(store, vault.Store(new byte[] { 1, 2, 3 },
                KylinEvidenceKeys.VaultKey(), now));
            int postCount = 0;
            KylinForensicUploader uploader = new KylinForensicUploader(store,
                new KylinCredential { DeviceId = "PC-001" }, null,
                (url, body) => { postCount++; return "{\"success\":true}"; }, () => now);
            uploader.SyncTick();
            now = now.AddSeconds(3601);
            uploader.SyncTick();
            Expect(postCount == 0 && !File.Exists(fullPath + ".sent"),
                "a null endpoint performed an upload or wrote a success marker");
        }
    }

    private static void Kylin_ExportEvidenceDecryptsToDateStructure()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => DateTime.Now, () => new byte[] { 0xab, 0xcd });
            byte[] firstPng = new byte[] { 0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4 };
            byte[] secondPng = new byte[] { 0x89, 0x50, 0x4e, 0x47, 9, 8, 7, 6, 5 };
            DateTime firstDate = new DateTime(2026, 1, 2, 3, 4, 5);
            DateTime secondDate = new DateTime(2026, 2, 3, 4, 5, 6);
            string firstRelative = vault.Store(firstPng, KylinEvidenceKeys.VaultKey(), firstDate);
            string secondRelative = vault.Store(secondPng, KylinEvidenceKeys.VaultKey(), secondDate);
            string outDir = Path.Combine(isolated.TempRoot, "exported-evidence");
            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();

            int exit = KylinClientCore.Run(new string[] { "--export-evidence", outDir }, output, error);
            Expect(exit == 0, "exporting two valid evidence files returned " + exit + ": " + error);
            string firstOutput = Path.Combine(outDir, firstRelative.Substring("vault\\".Length)
                .Replace('\\', Path.DirectorySeparatorChar));
            string secondOutput = Path.Combine(outDir, secondRelative.Substring("vault\\".Length)
                .Replace('\\', Path.DirectorySeparatorChar));
            firstOutput = Path.ChangeExtension(firstOutput, ".png");
            secondOutput = Path.ChangeExtension(secondOutput, ".png");
            Expect(File.Exists(firstOutput) && File.Exists(secondOutput),
                "export did not preserve both yyyy/MM/dd directory structures");
            Expect(SameBytes(File.ReadAllBytes(firstOutput), firstPng)
                && SameBytes(File.ReadAllBytes(secondOutput), secondPng),
                "an exported PNG differs from its original plaintext bytes");
            Expect(Directory.GetFiles(outDir, "*.png", SearchOption.AllDirectories).Length == 2,
                "export produced an unexpected number of PNG files");
        }
    }

    private static void Kylin_ExportEvidenceExitCodes()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();
            int exit = KylinClientCore.Run(new string[]
            {
                "--export-evidence", Path.Combine(isolated.TempRoot, "empty-export")
            }, output, error);
            Expect(exit == 21, "a missing/empty vault returned " + exit + " instead of 21");

            string badDirectory = Path.Combine(store.MachineDataRoot, "vault", "2026", "01", "02");
            Directory.CreateDirectory(badDirectory);
            File.WriteAllBytes(Path.Combine(badDirectory, "NG_bad.ngs"), Encoding.ASCII.GetBytes("NGSV1-short"));
            output = new StringWriter();
            error = new StringWriter();
            exit = KylinClientCore.Run(new string[]
            {
                "--export-evidence", Path.Combine(isolated.TempRoot, "bad-export")
            }, output, error);
            Expect(exit == 22, "an entirely undecryptable vault returned " + exit + " instead of 22");
            Expect(error.ToString().IndexOf("NG_bad.ngs", StringComparison.Ordinal) >= 0,
                "the decrypt failure was not surfaced with its evidence filename");
        }
    }

    private static void Kylin_ForensicSyncSkipsTruncatedCiphertext()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            DateTime now = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            string validPath = VaultPath(store, vault.Store(new byte[] { 1, 2, 3, 4 },
                KylinEvidenceKeys.VaultKey(), now));
            byte[] validCiphertext = File.ReadAllBytes(validPath);
            string truncatedPath = Path.Combine(Path.GetDirectoryName(validPath), "NG_20260102_000000_0000.ngs");
            File.WriteAllBytes(truncatedPath, Encoding.ASCII.GetBytes("NGSV1-short"));
            int postCount = 0;
            byte[] uploaded = null;
            KylinForensicUploader uploader = new KylinForensicUploader(store,
                new KylinCredential { DeviceId = "PC-001" }, "http://kylin.test:8888",
                (url, body) => { postCount++; uploaded = body; return "{\"success\":true}"; }, () => now);
            uploader.SyncTick();
            now = now.AddSeconds(3601);
            uploader.SyncTick();
            Expect(postCount == 1 && SameBytes(uploaded, validCiphertext),
                "a truncated vault entry blocked or replaced the next valid ciphertext upload");
            Expect(!File.Exists(truncatedPath + ".sent") && File.Exists(validPath + ".sent"),
                "truncated input received a marker or the valid upload was not marked");
            Expect((uploader.LastMessage ?? "").IndexOf("truncated", StringComparison.OrdinalIgnoreCase) >= 0,
                "the truncated input was skipped without an honest diagnostic note");
        }
    }

    private static void Kylin_ForensicSyncRejectedResponseDoesNotMarkSent()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            DateTime now = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => now, () => new byte[] { 0xab, 0xcd });
            string fullPath = VaultPath(store, vault.Store(new byte[] { 1, 2, 3, 4 },
                KylinEvidenceKeys.VaultKey(), now));
            int postCount = 0;
            KylinForensicUploader uploader = new KylinForensicUploader(store,
                new KylinCredential { DeviceId = "PC-001" }, "http://kylin.test:8888",
                (url, body) =>
                {
                    postCount++;
                    return postCount == 1 ? "{\"success\":false,\"error\":\"reject\"}"
                        : "{\"success\":true,\"id\":\"retry\"}";
                }, () => now);
            uploader.SyncTick();
            now = now.AddSeconds(3601);
            uploader.SyncTick();
            Expect(postCount == 1 && !File.Exists(fullPath + ".sent"),
                "a rejected upload was marked sent");
            Expect((uploader.LastMessage ?? "").IndexOf("rejected", StringComparison.OrdinalIgnoreCase) >= 0,
                "a rejected upload did not surface a diagnostic note");
            now = now.AddSeconds(3601);
            uploader.SyncTick();
            Expect(postCount == 2 && File.Exists(fullPath + ".sent"),
                "a rejected file was not retried or its later success was not marked");
        }
    }

    private static void Kylin_ExportEvidenceDefaultsToCallerDesktop()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            DateTime storedAt = new DateTime(2026, 1, 2, 3, 4, 5);
            KylinEvidenceVault vault = new KylinEvidenceVault(store, new FakePosixPermissions(),
                () => storedAt, () => new byte[] { 0xab, 0xcd });
            byte[] png = new byte[] { 0x89, 0x50, 0x4e, 0x47, 4, 3, 2, 1 };
            string relative = vault.Store(png, KylinEvidenceKeys.VaultKey(), storedAt);
            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();
            string before = DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            int exit = KylinClientCore.Run(new string[] { "--export-evidence" }, output, error);
            string after = DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            Expect(exit == 0, "default-directory export returned " + exit + ": " + error);
            string expectedName = Path.ChangeExtension(Path.GetFileName(relative), ".png");
            string expectedRelativeDirectory = relative.Substring("vault\\".Length,
                relative.LastIndexOf('\\') - "vault\\".Length).Replace('\\', Path.DirectorySeparatorChar);
            string firstCandidate = Path.Combine(isolated.Home, "Desktop", "NetGuard取证_" + before,
                expectedRelativeDirectory, expectedName);
            string secondCandidate = Path.Combine(isolated.Home, "Desktop", "NetGuard取证_" + after,
                expectedRelativeDirectory, expectedName);
            string exported = File.Exists(firstCandidate) ? firstCandidate : secondCandidate;
            Expect(File.Exists(exported), "default export did not use <HOME>/Desktop/NetGuard取证_yyyyMMdd");
            Expect(SameBytes(File.ReadAllBytes(exported), png),
                "default-directory export did not preserve the plaintext PNG bytes");
        }
    }

    private static void Kylin_DaemonAutoSyncPolicyGateBuildsDeviceBoundUploader()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            SaveWatchTestCredential(store);
            store.SavePolicy(CanonicalPolicyText() + "shot_auto_sync=on\n");
            KylinLoginSession alice = LoginSession("7", 1000, 1001);
            FakeX11Screen screen = DaemonScreen();
            FakeLoginSessionSource sessions = new FakeLoginSessionSource(RepeatedSessions(alice, 100));
            KylinWatermarkDaemon daemon = DaemonForTest(store,
                new FakeServerEndpointSource("kylin.test:8888"), new ScriptedWatchTransportFactory(),
                sessions, new FakeLoginPageResolver(),
                new FakeX11ScreenFactory(screen), line => { }, new MemoryIdentityStore());
            FieldInfo uploaderField = typeof(KylinWatermarkDaemon).GetField("_forensicUploader",
                BindingFlags.Instance | BindingFlags.NonPublic);
            FieldInfo deviceField = typeof(KylinWatermarkDaemon).GetField("_forensicSyncDevice",
                BindingFlags.Instance | BindingFlags.NonPublic);
            FieldInfo urlField = typeof(KylinWatermarkDaemon).GetField("_forensicSyncUrlBase",
                BindingFlags.Instance | BindingFlags.NonPublic);
            Expect(uploaderField != null && deviceField != null && urlField != null,
                "the daemon has no auto-sync uploader state");
            WithDaemonTiming(() =>
            {
                using (DaemonRun run = new DaemonRun(daemon))
                {
                    run.WaitUntil(() =>
                    {
                        object uploader = uploaderField.GetValue(daemon);
                        if (uploader == null) return false;
                        FieldInfo next = typeof(KylinForensicUploader).GetField("_nextSyncAt",
                            BindingFlags.Instance | BindingFlags.NonPublic);
                        return next != null && (DateTime)next.GetValue(uploader) != DateTime.MinValue;
                    }, "shot_auto_sync=on did not construct and tick the daemon uploader");
                    Expect((string)deviceField.GetValue(daemon) == "PC-001"
                        && (string)urlField.GetValue(daemon) == "http://kylin.test:8888",
                        "the daemon uploader is not bound to credential.DeviceId and the configured endpoint");
                    using (LoginReadBarrier barrier = sessions.BlockNextRead())
                    {
                        Expect(barrier.Entered.Wait(5000),
                            "the daemon did not reach the gated login read after auto-sync was enabled");
                        // The previous tick is complete and the next tick is blocked before
                        // ResolvePolicyLocked. The policy replacement happens-before Release.Set().
                        store.SavePolicy(CanonicalPolicyText() + "shot_auto_sync=off\n");
                        barrier.Release.Set();
                        run.WaitUntil(() => uploaderField.GetValue(daemon) == null,
                            "turning shot_auto_sync off did not disable the live daemon uploader");
                    }
                }
            });
        }
    }

    private static TestEntry[] RegisteredTests()
    {
        return new TestEntry[]
        {
            new TestEntry("Kylin_CapabilitiesRejectLoongArchAndWayland", Kylin_CapabilitiesRejectLoongArchAndWayland),
            new TestEntry("Kylin_PolicyStoreAtomicWriteAndCredentialAcl", Kylin_PolicyStoreAtomicWriteAndCredentialAcl),
            new TestEntry("Kylin_UserAndMachineRootsNeverUseSystemProfile", Kylin_UserAndMachineRootsNeverUseSystemProfile),
            new TestEntry("Kylin_PackageContainsNoSecret", Kylin_PackageContainsNoSecret),
            new TestEntry("Kylin_PackagePublicationFailureCleansTemporaryFiles", Kylin_PackagePublicationFailureCleansTemporaryFiles),
            new TestEntry("Kylin_MissingCredentialUsesSafeBaselineWithoutWatch", Kylin_MissingCredentialUsesSafeBaselineWithoutWatch),
            new TestEntry("Kylin_InvalidUtf8PolicyUsesSafeBaseline", Kylin_InvalidUtf8PolicyUsesSafeBaseline),
            new TestEntry("Kylin_PolicyStoreSerializesSameProcessWriters", Kylin_PolicyStoreSerializesSameProcessWriters),
            new TestEntry("Kylin_WindowsExternalLockRejectsConcurrentWriter", Kylin_WindowsExternalLockRejectsConcurrentWriter),
            new TestEntry("Kylin_PolicyStoreFailurePreservesCredential", Kylin_PolicyStoreFailurePreservesCredential),
            new TestEntry("Kylin_WindowsReplaceFailurePreservesCredential", Kylin_WindowsReplaceFailurePreservesCredential),
            new TestEntry("Kylin_LogindUnresolvedDoesNotAdvanceGeneration", Kylin_LogindUnresolvedDoesNotAdvanceGeneration),
            new TestEntry("Kylin_LogindPrefersGraphicalOverLexicographic", Kylin_LogindPrefersGraphicalOverLexicographic),
            new TestEntry("Kylin_LogindOnlyNonGraphicalReturnsParsedNoActiveSession", Kylin_LogindOnlyNonGraphicalReturnsParsedNoActiveSession),
            new TestEntry("Kylin_LogindTwoGraphicalSessionsDegraded", Kylin_LogindTwoGraphicalSessionsDegraded),
            new TestEntry("Kylin_LogindWaylandOnlyDegraded", Kylin_LogindWaylandOnlyDegraded),
            new TestEntry("Kylin_LoginPageResolverReadsProcEnvironFallbackXauthority", Kylin_LoginPageResolverReadsProcEnvironFallbackXauthority),
            new TestEntry("Kylin_LoginUidIsNotWtsLuid", Kylin_LoginUidIsNotWtsLuid),
            new TestEntry("Kylin_WatchRequiresProvisionedCredentialAndValidIdentity", Kylin_WatchRequiresProvisionedCredentialAndValidIdentity),
            new TestEntry("Kylin_WatchCanonicalRequestMatchesExistingProtocol", Kylin_WatchCanonicalRequestMatchesExistingProtocol),
            new TestEntry("Kylin_WatchRetryKeepsSingleInFlightRequest", Kylin_WatchRetryKeepsSingleInFlightRequest),
            new TestEntry("Kylin_WatchStaleNotCurrentCompletionNeverPersists", Kylin_WatchStaleNotCurrentCompletionNeverPersists),
            new TestEntry("Kylin_WatchRestartIdentityChangeResetsPolicyCache", Kylin_WatchRestartIdentityChangeResetsPolicyCache),
            new TestEntry("Kylin_PolicyGenerationStoreStrictLoadAndAtomicSave", Kylin_PolicyGenerationStoreStrictLoadAndAtomicSave),
            new TestEntry("Kylin_WatchCredentialScrubFailureRequiresCleanBaseline", Kylin_WatchCredentialScrubFailureRequiresCleanBaseline),
            new TestEntry("Kylin_WatchCrossProcessPolicyPoisonFailsClosed", Kylin_WatchCrossProcessPolicyPoisonFailsClosed),
            new TestEntry("Kylin_WatchSigned200MarkerFailureRequiresCleanBaseline", Kylin_WatchSigned200MarkerFailureRequiresCleanBaseline),
            new TestEntry("Kylin_WatchDeviceRevokedMarkerFailureRequiresCleanBaseline", Kylin_WatchDeviceRevokedMarkerFailureRequiresCleanBaseline),
            new TestEntry("Kylin_WatchTimeStoreRejectsOversizedFile", Kylin_WatchTimeStoreRejectsOversizedFile),
            new TestEntry("Kylin_LogindSessionEnumerationIsBounded", Kylin_LogindSessionEnumerationIsBounded),
            new TestEntry("Kylin_LogindStreamReadIsBounded", Kylin_LogindStreamReadIsBounded),
            new TestEntry("Kylin_WatchSingleInFlightConcurrentBeginRace", Kylin_WatchSingleInFlightConcurrentBeginRace),
            new TestEntry("Kylin_WatchCredentialFailuresPrintNoSecrets", Kylin_WatchCredentialFailuresPrintNoSecrets),
            new TestEntry("Kylin_SelfCheckOutputsCapabilityTruth", Kylin_SelfCheckOutputsCapabilityTruth),
            new TestEntry("Kylin_SelfCheckCredentialProbeUnknownWithoutHome", Kylin_SelfCheckCredentialProbeUnknownWithoutHome),
            new TestEntry("Kylin_WatermarkUnitContract", Kylin_WatermarkUnitContract),
            new TestEntry("Kylin_BakedConstantIsDefaultHash", Kylin_BakedConstantIsDefaultHash),
            new TestEntry("Kylin_EvidenceKeyMaterialMatchesWindowsDomain", Kylin_EvidenceKeyMaterialMatchesWindowsDomain),
            new TestEntry("Kylin_BuildScriptBakesKylinBakedSource", Kylin_BuildScriptBakesKylinBakedSource),
            new TestEntry("Kylin_M1AcceptanceChecklistCoversRealMachineRisks", Kylin_M1AcceptanceChecklistCoversRealMachineRisks),
            new TestEntry("Kylin_PackageContainsExpectedBinarySystemdAndNoSecrets", Kylin_PackageContainsExpectedBinarySystemdAndNoSecrets),
            new TestEntry("Kylin_BuildUsesExistingOfflineDotnetAndCache", Kylin_BuildUsesExistingOfflineDotnetAndCache),
            new TestEntry("Kylin_DocsDoNotClaimWdaOrX11Complete", Kylin_DocsDoNotClaimWdaOrX11Complete),
            new TestEntry("Kylin_CredentialDestinationSymlinkRejectedBeforeChmodOrReplace", Kylin_CredentialDestinationSymlinkRejectedBeforeChmodOrReplace),
            new TestEntry("Kylin_X11FakeRecordsFramesAndConnectArgs", Kylin_X11FakeRecordsFramesAndConnectArgs),
            new TestEntry("Kylin_X11FactoryIsNullOffLinux", Kylin_X11FactoryIsNullOffLinux),
            new TestEntry("Kylin_X11NativeStructLayoutsMatchLP64", Kylin_X11NativeStructLayoutsMatchLP64),
            new TestEntry("Kylin_X11FailureReasonSurvivesDisconnectAndDispose", Kylin_X11FailureReasonSurvivesDisconnectAndDispose),
            new TestEntry("Kylin_X11NativeErrorAndCompositorWiring", Kylin_X11NativeErrorAndCompositorWiring),
            new TestEntry("Kylin_X11NativeFrameOutputTargeting", Kylin_X11NativeFrameOutputTargeting),
            new TestEntry("Kylin_X11LibraryProbeReportsMissingAndClosesHandles", Kylin_X11LibraryProbeReportsMissingAndClosesHandles),
            new TestEntry("Kylin_CaptureTriggerAllowNeverFires", Kylin_CaptureTriggerAllowNeverFires),
            new TestEntry("Kylin_CaptureTriggerSameShaSuppressedWithinThirtySeconds", Kylin_CaptureTriggerSameShaSuppressedWithinThirtySeconds),
            new TestEntry("Kylin_CaptureTriggerDifferentShaCapturesImmediately", Kylin_CaptureTriggerDifferentShaCapturesImmediately),
            new TestEntry("Kylin_CaptureTriggerQueueCapsAtFour", Kylin_CaptureTriggerQueueCapsAtFour),
            new TestEntry("Kylin_CaptureShaMatchesManagedSha256", Kylin_CaptureShaMatchesManagedSha256),
            new TestEntry("Kylin_PngEncodeRoundTripsPixelsThroughDeflate", Kylin_PngEncodeRoundTripsPixelsThroughDeflate),
            new TestEntry("Kylin_VaultWritesNgsEnvelopeAtDatePath", Kylin_VaultWritesNgsEnvelopeAtDatePath),
            new TestEntry("Kylin_VaultPruneByDaysThenQuota", Kylin_VaultPruneByDaysThenQuota),
            new TestEntry("Kylin_ForensicSyncUploadsCiphertextShaAndMarksSent", Kylin_ForensicSyncUploadsCiphertextShaAndMarksSent),
            new TestEntry("Kylin_ForensicSyncFailsClosedWithoutEndpoint", Kylin_ForensicSyncFailsClosedWithoutEndpoint),
            new TestEntry("Kylin_ForensicSyncSurfacesOversizeSkipDiagnostic", Kylin_ForensicSyncSurfacesOversizeSkipDiagnostic),
            new TestEntry("Kylin_ForensicSyncSkipsTruncatedCiphertext", Kylin_ForensicSyncSkipsTruncatedCiphertext),
            new TestEntry("Kylin_ForensicSyncRejectedResponseDoesNotMarkSent", Kylin_ForensicSyncRejectedResponseDoesNotMarkSent),
            new TestEntry("Kylin_ExportEvidenceDecryptsToDateStructure", Kylin_ExportEvidenceDecryptsToDateStructure),
            new TestEntry("Kylin_ExportEvidenceExitCodes", Kylin_ExportEvidenceExitCodes),
            new TestEntry("Kylin_ExportEvidenceDefaultsToCallerDesktop", Kylin_ExportEvidenceDefaultsToCallerDesktop),
            new TestEntry("Kylin_DaemonAutoSyncPolicyGateBuildsDeviceBoundUploader", Kylin_DaemonAutoSyncPolicyGateBuildsDeviceBoundUploader),
            new TestEntry("Kylin_DaemonCapturePipelineWritesVaultEntry", Kylin_DaemonCapturePipelineWritesVaultEntry),
            new TestEntry("Kylin_DaemonAllowPolicySkipsCaptureAndVault", Kylin_DaemonAllowPolicySkipsCaptureAndVault),
            new TestEntry("Kylin_DaemonVaultOffSkipsCaptureAndVault", Kylin_DaemonVaultOffSkipsCaptureAndVault),
            new TestEntry("Kylin_DaemonPolicyChangesGateCaptureEveryTick", Kylin_DaemonPolicyChangesGateCaptureEveryTick),
            new TestEntry("Kylin_DaemonReplansTilesAfterOutputGeometryChange", Kylin_DaemonReplansTilesAfterOutputGeometryChange),
            new TestEntry("Kylin_DaemonMissingEvidenceKeyDisablesPipelineEndToEnd", Kylin_DaemonMissingEvidenceKeyDisablesPipelineEndToEnd),
            new TestEntry("Kylin_DaemonCapturePrecheckUsesPresenceEdgeAndThirtySeconds", Kylin_DaemonCapturePrecheckUsesPresenceEdgeAndThirtySeconds),
            new TestEntry("Kylin_KvLinesParseDuplicatesLastWins", Kylin_KvLinesParseDuplicatesLastWins),
            new TestEntry("Kylin_VisualSpecParsesWhitelistedKeysWithClamps", Kylin_VisualSpecParsesWhitelistedKeysWithClamps),
            new TestEntry("Kylin_VisualSpecBaselineDefaultsMirrorWindowsSafeBaseline", Kylin_VisualSpecBaselineDefaultsMirrorWindowsSafeBaseline),
            new TestEntry("Kylin_EvidencePolicyMirrorsWindowsKeysAndDefaults", Kylin_EvidencePolicyMirrorsWindowsKeysAndDefaults),
            new TestEntry("Kylin_EvidencePolicySafeBaselineForced", Kylin_EvidencePolicySafeBaselineForced),
            new TestEntry("Kylin_EvidencePolicyMissingBakedHashDisablesCapture", Kylin_EvidencePolicyMissingBakedHashDisablesCapture),
            new TestEntry("Kylin_DaemonBaselineUsesSafeBaselineForcedPolicy", Kylin_DaemonBaselineUsesSafeBaselineForcedPolicy),
            new TestEntry("Kylin_TilePlannerCoversOutputOnGrid", Kylin_TilePlannerCoversOutputOnGrid),
            new TestEntry("Kylin_TilePlannerSubstitutesPlaceholders", Kylin_TilePlannerSubstitutesPlaceholders),
            new TestEntry("Kylin_TilePlannerAdaptiveColorBuckets", Kylin_TilePlannerAdaptiveColorBuckets),
            new TestEntry("Kylin_X11RotationSourceTransformAnchorsEachTile", Kylin_X11RotationSourceTransformAnchorsEachTile),
            new TestEntry("Kylin_X11TileSourceLayoutPadsInkBox", Kylin_X11TileSourceLayoutPadsInkBox),
            new TestEntry("Kylin_TilePlannerEmptyIdentityUsesDash", Kylin_TilePlannerEmptyIdentityUsesDash),
            new TestEntry("Kylin_TilePlannerGoldenBaselineCommandSequence", Kylin_TilePlannerGoldenBaselineCommandSequence),
            new TestEntry("Kylin_ServerEndpointParsesHostPortOnly", Kylin_ServerEndpointParsesHostPortOnly),
            new TestEntry("Kylin_EndpointToUrlPrefixesHttp", Kylin_EndpointToUrlPrefixesHttp),
            new TestEntry("Kylin_DaemonScrubHappensBeforeDefaultStoreConstruction", Kylin_DaemonScrubHappensBeforeDefaultStoreConstruction),
            new TestEntry("Kylin_DaemonOfflineColdStartDrawsCachedPolicy", Kylin_DaemonOfflineColdStartDrawsCachedPolicy),
            new TestEntry("Kylin_DaemonCorruptCacheFallsClosedToBaselineDefaults", Kylin_DaemonCorruptCacheFallsClosedToBaselineDefaults),
            new TestEntry("Kylin_DaemonNoCredentialStillDrawsBaseline", Kylin_DaemonNoCredentialStillDrawsBaseline),
            new TestEntry("Kylin_DaemonStaleCompletionSchedulesNextWatch", Kylin_DaemonStaleCompletionSchedulesNextWatch),
            new TestEntry("Kylin_DaemonSessionSwitchRedrawsWithNewIdentity", Kylin_DaemonSessionSwitchRedrawsWithNewIdentity),
            new TestEntry("Kylin_DaemonFramesCarryOutputName", Kylin_DaemonFramesCarryOutputName),
            new TestEntry("Kylin_DaemonSessionGoneClosesScreen", Kylin_DaemonSessionGoneClosesScreen),
            new TestEntry("Kylin_DaemonEmitsDegradedSentinels", Kylin_DaemonEmitsDegradedSentinels),
            new TestEntry("Kylin_DaemonEmitsActiveSentinelWithPolicyRev", Kylin_DaemonEmitsActiveSentinelWithPolicyRev),
            new TestEntry("Kylin_DaemonEndpointMissingSkipsWatchLogsSentinel", Kylin_DaemonEndpointMissingSkipsWatchLogsSentinel),
            new TestEntry("Kylin_DaemonRaisesPeriodically", Kylin_DaemonRaisesPeriodically),
            new TestEntry("Kylin_DaemonIoErrorHandlerRecordsAndReturns", Kylin_DaemonIoErrorHandlerRecordsAndReturns),
            new TestEntry("EvidenceCrypto_LegacyGoldenDecrypts", EvidenceCryptoContractTests.LegacyGoldenDecrypts, true),
            new TestEntry("EvidenceCrypto_InvalidBlobsPreserveLegacyErrors", EvidenceCryptoContractTests.InvalidBlobsPreserveLegacyErrors, true),
            new TestEntry("EvidenceCrypto_NullIvGeneratesRandomPerMessage", EvidenceCryptoContractTests.NullIvGeneratesRandomPerMessage, true)
        };
    }

    private static int Main(string[] args)
    {
        string filter = args != null && args.Length == 2 && args[0] == "--filter" ? args[1] : null;
        if (args != null && args.Length != 0 && filter == null)
        {
            Console.WriteLine("Usage: NetGuardKylinClientTests [--filter substring]");
            return 2;
        }

        TestEntry[] tests = RegisteredTests();
        int selected = 0;
        int passed = 0;
        int failed = 0;
        for (int i = 0; i < tests.Length; i++)
        {
            if (filter != null && tests[i].Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0) continue;
            selected++;
            try
            {
                tests[i].Body();
                passed++;
                if (!tests[i].PrintsOwnPass) Console.WriteLine("PASS " + tests[i].Name);
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine("FAIL " + tests[i].Name + ": " + ex.GetType().Name + ": " + ex.Message);
            }
        }
        if (selected == 0)
        {
            Console.WriteLine("Zero matching tests: " + filter);
            return 2;
        }
        Console.WriteLine("NET8_KYLIN_CLIENT_TESTS=" + passed + " FAILURES=" + failed);
        return failed == 0 ? 0 : 1;
    }
}
