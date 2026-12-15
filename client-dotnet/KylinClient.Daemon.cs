using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;

namespace NetGuard.Kylin
{
    /// <summary>Owns the active-session overlay and the single long-poll Watch loop.</summary>
    public sealed class KylinWatermarkDaemon
    {
        internal static int SessionPollMs = 5000;
        internal static int DefaultRedrawMs = 60000;
        internal static int ReconnectBackoffMinMs = 5000;
        internal static int ReconnectBackoffMaxMs = 300000;

        private const int CaretakerPollMs = 2000;
        private const string IoFailureReason = "x11-connection-lost";

        private static readonly object IoGate = new object();
        private static readonly XIoErrorHandler IoDispatcher = DispatchIoError;
        private static Action _ioListener;
        private static bool _ioHandlerInstalled;

        private readonly KylinPolicyStore _store;
        private readonly IServerEndpointSource _endpoint;
        private readonly IKylinWatchTransportFactory _transports;
        private readonly ILoginSessionSource _sessions;
        private readonly ILoginPageResolver _pages;
        private readonly IX11ScreenFactory _screens;
        private readonly Func<string> _hostnameProvider;
        private readonly Func<DateTime> _clock;
        private readonly Action<string> _log;
        private readonly KylinCredentialProvider _credentials;
        private readonly IKylinIdentityStore _identityStore;
        private readonly KylinPolicyGenerationStore _generations;
        private readonly RecordingSessionSource _recordingSessions;
        private readonly ReplaySessionSource _replaySessions;
        private readonly KylinIdentityTracker _identities;
        private readonly object _gate = new object();
        private readonly AutoResetEvent _wake = new AutoResetEvent(false);
        private readonly Stopwatch _elapsed = new Stopwatch();

        private CancellationToken _cancellation;
        private Thread _caretaker;
        private IX11Screen _screen;
        private KylinX11Session _connection;
        private KylinLoginSession _activeSession;
        private KylinLoginPage _activePage;
        private KylinIdentity _activeIdentity;
        private string _sessionKey = "";
        private string _watchUrlBase;
        private KylinWatchClient _watch;
        private long _nextRedrawAt;
        private long _nextReconnectAt;
        private long _nextWatchAt = long.MaxValue;
        private int _reconnectBackoff;
        private int _watchBackoff;
        private bool _forceRedraw = true;
        private string _lastDegraded = "";
        private string _offlinePolicy;
        private bool _identityRequiresBaseline;
        private readonly ICaptureEngine _capture;
        private readonly KylinEvidenceVault _vault;
        private readonly IX11Clipboard _clipboard;
        private readonly Func<string> _evidenceKeyHash;
        private KylinCaptureTrigger _captureTrigger;
        private string _captureTriggerPolicy;
        private bool _hadImageTarget;
        private DateTime _lastCaptureAt = DateTime.MinValue;
        private DateTime _lastPruneAt = DateTime.MinValue;
        private KylinForensicUploader _forensicUploader;
        private string _forensicSyncDevice;
        private string _forensicSyncUrlBase;

        public KylinWatermarkDaemon(KylinPolicyStore store, IServerEndpointSource endpoint,
            IKylinWatchTransportFactory transports, ILoginSessionSource sessions, ILoginPageResolver pages,
            IX11ScreenFactory screens, Func<string> hostnameProvider, Func<DateTime> clock,
            Action<string> log, ICaptureEngine capture = null, KylinEvidenceVault vault = null,
            IX11Clipboard clipboard = null)
            : this(store, endpoint, transports, sessions, pages, screens, hostnameProvider, clock, log,
                new KylinIdentityFileStore(store), new KylinPolicyGenerationStore(store),
                capture, vault, clipboard, null)
        {
        }

        /// <summary>Constructor-injected durable stores keep daemon tests isolated from production roots.</summary>
        internal KylinWatermarkDaemon(KylinPolicyStore store, IServerEndpointSource endpoint,
            IKylinWatchTransportFactory transports, ILoginSessionSource sessions, ILoginPageResolver pages,
            IX11ScreenFactory screens, Func<string> hostnameProvider, Func<DateTime> clock,
            Action<string> log, IKylinIdentityStore identityStore, KylinPolicyGenerationStore generations,
            ICaptureEngine capture = null, KylinEvidenceVault vault = null,
            IX11Clipboard clipboard = null, Func<string> evidenceKeyHash = null)
        {
            _store = store ?? throw new ArgumentNullException("store");
            _endpoint = endpoint ?? throw new ArgumentNullException("endpoint");
            _transports = transports ?? throw new ArgumentNullException("transports");
            _sessions = sessions ?? throw new ArgumentNullException("sessions");
            _pages = pages ?? throw new ArgumentNullException("pages");
            _screens = screens ?? throw new ArgumentNullException("screens");
            _hostnameProvider = hostnameProvider ?? throw new ArgumentNullException("hostnameProvider");
            _clock = clock ?? throw new ArgumentNullException("clock");
            _log = log ?? throw new ArgumentNullException("log");
            _identityStore = identityStore ?? throw new ArgumentNullException("identityStore");
            _generations = generations ?? throw new ArgumentNullException("generations");
            _capture = capture;
            _vault = vault;
            _clipboard = clipboard;
            _evidenceKeyHash = evidenceKeyHash ?? (() => KylinBakedConfig.UninstallKeyHash);
            _credentials = new KylinCredentialProvider(store);
            _recordingSessions = new RecordingSessionSource(sessions);
            _replaySessions = new ReplaySessionSource(_recordingSessions);
            _identities = new KylinIdentityTracker(_recordingSessions, identityStore);
        }

        public int Run(CancellationToken cancellation)
        {
            _cancellation = cancellation;
            _reconnectBackoff = MinimumBackoff();
            _watchBackoff = MinimumBackoff();
            _elapsed.Restart();
            InstallIoErrorHandler(OnIoError);
            if (!cancellation.IsCancellationRequested)
            {
                _caretaker = new Thread(CaretakerLoop);
                _caretaker.IsBackground = true;
                _caretaker.Name = "NetGuard Kylin overlay caretaker";
                _caretaker.Start();
            }

            long nextSessionAt = 0;
            try
            {
                while (!cancellation.IsCancellationRequested)
                {
                    long now = NowMs();
                    long wakeAt;
                    lock (_gate)
                    {
                        if (now >= nextSessionAt)
                        {
                            TickLocked();
                            nextSessionAt = NowMs() + Math.Max(1, SessionPollMs);
                        }
                        if (_watch != null && !_watch.InFlight && NowMs() >= _nextWatchAt)
                            StartWatchLocked();
                        wakeAt = nextSessionAt;
                        if (_watch != null && _nextWatchAt != long.MaxValue)
                            wakeAt = Math.Min(wakeAt, _nextWatchAt);
                    }

                    int delay = (int)Math.Max(0, Math.Min(int.MaxValue, wakeAt - NowMs()));
                    if (delay > 0) _wake.WaitOne(delay);
                    else Thread.Yield();
                }
            }
            finally
            {
                lock (_gate)
                {
                    AbortWatchLocked();
                    CloseScreenLocked();
                    _activeSession = null;
                    _activePage = null;
                    _activeIdentity = null;
                }
                if (_caretaker != null)
                {
                    _caretaker.Join(5000);
                    _caretaker = null;
                }
                RemoveIoErrorHandler(OnIoError);
                _elapsed.Stop();
            }
            return 0;
        }

        /// <summary>Scrubs inherited installer overrides before the production store reads its roots.</summary>
        public static KylinPolicyStore CreateDefaultStore()
        {
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", null);
            Environment.SetEnvironmentVariable("NG_INSTALL_DEST", null);
            Environment.SetEnvironmentVariable("NG_INSTALL_UI", null);
            return new KylinPolicyStore(null);
        }

        private void TickLocked()
        {
            KylinLoginSession session;
            try { session = _sessions.ReadActiveSession(); }
            catch { session = null; }
            if (session == null)
            {
                HandleNoSessionLocked();
                _nextReconnectAt = NowMs() + NextReconnectBackoff();
                return;
            }
            if (!session.HasActiveSession)
            {
                HandleNoSessionLocked();
                if (session.NoActiveReason == "multi-graphical-session"
                    || session.NoActiveReason == "wayland-session")
                    LogDegraded(session.NoActiveReason);
                return;
            }

            string observedKey = SessionKey(session);
            bool sessionChanged = _activeSession == null || observedKey != _sessionKey;
            if (sessionChanged)
            {
                if (_activeSession != null)
                {
                    _identityRequiresBaseline = true;
                    _offlinePolicy = null;
                }
                AbortWatchLocked();
                CloseScreenLocked();
                _activeIdentity = null;
                _sessionKey = observedKey;
                _forceRedraw = true;
                _nextReconnectAt = NowMs();
                _reconnectBackoff = MinimumBackoff();
            }
            _activeSession = session;

            KylinLoginPage page;
            try { page = _pages.Resolve(session); }
            catch { page = null; }
            if (page == null || !page.Resolved)
            {
                _activePage = null;
                AbortWatchLocked();
                CloseScreenLocked();
                LogDegraded("xauth-unreadable");
                _nextReconnectAt = NowMs() + NextReconnectBackoff();
                return;
            }
            _activePage = page;

            if (_screen != null && !_screen.IsConnected)
            {
                LogDegraded(FreshFailureReason(_screen, null));
                CloseScreenLocked();
                _forceRedraw = true;
            }
            if (_screen == null)
            {
                if (NowMs() < _nextReconnectAt) return;
                try { _screen = _screens.Create(); }
                catch { _screen = null; }
                if (_screen == null)
                {
                    LogDegraded("x11-unavailable");
                    _nextReconnectAt = NowMs() + NextReconnectBackoff();
                    return;
                }
                KylinX11Session connected = null;
                try { connected = _screen.Connect(page.Display, page.XauthorityPath); }
                catch { connected = null; }
                if (connected == null || !connected.Connected || !_screen.IsConnected)
                {
                    string reason = FreshFailureReason(_screen, connected);
                    CloseScreenLocked();
                    LogDegraded(reason);
                    _nextReconnectAt = NowMs() + NextReconnectBackoff();
                    return;
                }
                _connection = connected;
                _reconnectBackoff = MinimumBackoff();
                _forceRedraw = true;
                _lastDegraded = "";
            }

            try { _screen.Raise(); }
            catch { }
            if (!EnsureScreenConnectedLocked()) return;

            KylinCredential credential = null;
            try { credential = _credentials.TryRead(); }
            catch { credential = null; }
            KylinIdentity previousIdentity = _activeIdentity;
            _activeIdentity = null;
            if (credential != null)
            {
                _recordingSessions.Last = null;
                try
                {
                    _activeIdentity = _identities.ReadCurrent(credential.DeviceId,
                        _hostnameProvider(), true);
                }
                catch { _activeIdentity = null; }
            }
            else
            {
                _identityRequiresBaseline = true;
                _offlinePolicy = null;
            }
            if (previousIdentity != null && _activeIdentity != null
                && (!previousIdentity.SameFenceIdentity(_activeIdentity)
                    || previousIdentity.IdentityGeneration != _activeIdentity.IdentityGeneration))
            {
                _identityRequiresBaseline = true;
                _offlinePolicy = null;
                _forceRedraw = true;
                AbortWatchLocked();
            }

            long now = NowMs();
            // One policy read per tick feeds redraw, capture gating and auto-sync alike,
            // so all three consumers see the same per-tick policy value.
            string policy = ResolvePolicyLocked();
            if (_forceRedraw || now >= _nextRedrawAt)
            {
                if (!RedrawLocked(policy)) return;
                _nextRedrawAt = NowMs() + Math.Max(1, DefaultRedrawMs);
                _forceRedraw = false;
            }
            CaptureEvidenceLocked(policy);
            SyncForensicEvidenceLocked(policy, credential);
            UpdateWatchLocked();
        }

        private bool RedrawLocked(string policy)
        {
            if (_screen == null || !_screen.IsConnected || _connection == null
                || _activeSession == null || _activePage == null) return false;
            bool resolvedIdentity = _activeIdentity != null && _activeIdentity.Resolved
                && _activeIdentity.Provisioned;
            KylinVisualSpec spec;
            KylinEvidencePolicy evidencePolicy = ResolveEvidencePolicy(policy, out spec);
            string evidenceKeyHash;
            try { evidenceKeyHash = _evidenceKeyHash(); }
            catch { evidenceKeyHash = null; }
            if (!EvidenceCaptureEnabled(evidencePolicy, evidenceKeyHash)
                && string.IsNullOrEmpty(evidenceKeyHash))
                LogDegraded("evidence-key-missing");
            string username = resolvedIdentity && !string.IsNullOrEmpty(_activeIdentity.Username)
                ? _activeIdentity.Username : _activeSession.Username;
            KylinPageIdentity identity = new KylinPageIdentity
            {
                Username = username,
                Dept = spec.Dept,
                Ip = ""
            };
            DateTime now;
            try { now = _clock(); }
            catch { now = DateTime.Now; }

            // F11 ruling (plan Task 4): no XRandR event listening. Every redraw re-reads
            // the output set and re-plans, so resolution/output changes take effect at the
            // redraw cadence (DefaultRedrawMs, or each watch response). A failed read falls
            // back to the Connect snapshot, which keeps the pre-existing behavior.
            KylinX11Output[] freshOutputs = null;
            try { freshOutputs = _screen.TryReadOutputs(); }
            catch { freshOutputs = null; }
            IReadOnlyList<KylinX11Output> outputs =
                freshOutputs != null && freshOutputs.Length > 0
                    ? freshOutputs : _connection.Outputs;
            if (outputs == null || outputs.Count == 0)
            {
                LogDegraded("outputs-missing");
                CloseScreenLocked();
                _nextReconnectAt = NowMs() + NextReconnectBackoff();
                return false;
            }
            bool drawn = false;
            for (int i = 0; i < outputs.Count; i++)
            {
                KylinX11Output output = outputs[i];
                if (output == null || output.Width <= 0 || output.Height <= 0) continue;
                try
                {
                    _screen.Raise();
                    if (!EnsureScreenConnectedLocked()) return false;
                    KylinVisualFrame frame = KylinTilePlanner.Plan(spec, output, identity, now,
                        rect => _screen.SampleLuminance(new KylinRect
                        {
                            X = rect.X + output.X,
                            Y = rect.Y + output.Y,
                            Width = rect.Width,
                            Height = rect.Height
                        }));
                    frame.OutputName = output.Name;
                    _screen.Present(frame);
                }
                catch { }
                if (!EnsureScreenConnectedLocked()) return false;
                drawn = true;
            }
            if (drawn) LogActiveLocked(policy, username);
            return true;
        }

        private string ResolvePolicyLocked()
        {
            string policy;
            try { policy = _store.LoadPolicy(); }
            catch { policy = KylinPolicyStore.SafeBaseline; }
            bool resolvedIdentity = _activeIdentity != null && _activeIdentity.Resolved
                && _activeIdentity.Provisioned;
            if (!resolvedIdentity)
            {
                _identityRequiresBaseline = true;
                _offlinePolicy = null;
                policy = KylinPolicyStore.SafeBaseline;
            }
            else if (_identityRequiresBaseline)
            {
                policy = KylinPolicyStore.SafeBaseline;
            }
            else if (policy == KylinPolicyStore.SafeBaseline && _offlinePolicy != null)
            {
                // BeginWatch may replace an unowned durable cache before networking.
                // Keep the already displayed cold-start policy through offline retries.
                policy = _offlinePolicy;
            }
            if (resolvedIdentity && !_identityRequiresBaseline && policy != KylinPolicyStore.SafeBaseline)
                _offlinePolicy = policy;
            return policy;
        }

        private static KylinEvidencePolicy ResolveEvidencePolicy(string policy, out KylinVisualSpec spec)
        {
            KylinEvidencePolicy evidencePolicy = KylinEvidencePolicy.SafeBaselineForced();
            spec = null;
            if (policy != KylinPolicyStore.SafeBaseline)
            {
                IDictionary<string, string> kv;
                if (KylinVisualSpec.TryParseKvLines(policy, out kv))
                {
                    evidencePolicy = KylinEvidencePolicy.FromKv(kv);
                    if (!KylinVisualSpec.TryFromKv(kv, out spec)) spec = null;
                }
            }
            if (spec == null)
            {
                spec = KylinVisualSpec.BaselineDefaults();
                evidencePolicy = KylinEvidencePolicy.SafeBaselineForced();
            }
            return evidencePolicy;
        }

        /// <summary>Runs only on the daemon-loop thread; KylinCaptureTrigger is not thread-safe.</summary>
        private void CaptureEvidenceLocked(string policy)
        {
            if (_capture == null || _vault == null || _clipboard == null) return;
            KylinVisualSpec ignored;
            KylinEvidencePolicy evidencePolicy = ResolveEvidencePolicy(policy, out ignored);
            string evidenceKeyHash;
            try { evidenceKeyHash = _evidenceKeyHash(); }
            catch { evidenceKeyHash = null; }
            if (!evidencePolicy.VaultOn || !EvidenceCaptureEnabled(evidencePolicy, evidenceKeyHash))
            {
                _hadImageTarget = false;
                if (string.IsNullOrEmpty(evidenceKeyHash)) LogDegraded("evidence-key-missing");
                return;
            }

            if (_captureTrigger == null || _captureTriggerPolicy != evidencePolicy.ScreenshotPolicy)
            {
                _captureTrigger = new KylinCaptureTrigger(evidencePolicy.ScreenshotPolicy);
                _captureTriggerPolicy = evidencePolicy.ScreenshotPolicy;
            }
            DateTime now;
            try { now = _clock(); }
            catch { now = DateTime.Now; }
            if ((now - _lastPruneAt).TotalMinutes >= 5)
            {
                try { _vault.Prune(evidencePolicy); }
                catch { }
                _lastPruneAt = now;
            }

            bool hasImage;
            try { hasImage = _clipboard.TryHasImageTarget(); }
            catch { hasImage = false; }
            if (!hasImage)
            {
                _hadImageTarget = false;
                return;
            }
            bool presenceEdge = !_hadImageTarget;
            _hadImageTarget = true;
            if (!presenceEdge && (now - _lastCaptureAt).TotalSeconds < 30) return;

            byte[] png;
            try { png = _capture.CapturePng(); }
            catch { png = null; }
            if (png == null || png.Length == 0) return;
            _lastCaptureAt = now;
            string imageSha = KylinCaptureSha.Sha256Hex(png);
            if (!_captureTrigger.ShouldCapture(true, imageSha, now)) return;
            try { _vault.Store(png, KylinEvidenceKeys.VaultKey(), now); }
            catch { return; }

            string dequeued;
            _captureTrigger.TryDequeue(out dequeued);
            try { _vault.Prune(evidencePolicy); }
            catch { }
            _lastPruneAt = now;
        }

        private void SyncForensicEvidenceLocked(string policy, KylinCredential credential)
        {
            KylinVisualSpec ignored;
            KylinEvidencePolicy evidencePolicy = ResolveEvidencePolicy(policy, out ignored);
            if (!evidencePolicy.AutoSyncOn || credential == null || string.IsNullOrWhiteSpace(credential.DeviceId))
            {
                _forensicUploader = null;
                _forensicSyncDevice = null;
                _forensicSyncUrlBase = null;
                return;
            }

            string endpoint;
            try { endpoint = _endpoint.TryRead(); }
            catch { endpoint = null; }
            string urlBase = KylinEndpointUrl.ToUrlBase(endpoint);
            if (string.IsNullOrWhiteSpace(urlBase))
            {
                _forensicUploader = null;
                _forensicSyncDevice = null;
                _forensicSyncUrlBase = null;
                return;
            }
            if (_forensicUploader == null || _forensicSyncDevice != credential.DeviceId
                || _forensicSyncUrlBase != urlBase)
            {
                _forensicUploader = new KylinForensicUploader(_store, credential, urlBase,
                    KylinHttpOctetPost.Post, _clock);
                _forensicSyncDevice = credential.DeviceId;
                _forensicSyncUrlBase = urlBase;
            }
            try { _forensicUploader.SyncTick(); }
            catch (Exception ex)
            {
                try { _log("NG-KYLIN forensic sync failed: " + ex.Message); } catch { }
                return;
            }
            if (!string.IsNullOrEmpty(_forensicUploader.LastMessage))
            {
                try { _log("NG-KYLIN forensic sync " + _forensicUploader.LastMessage); } catch { }
            }
        }

        private bool EnsureScreenConnectedLocked()
        {
            if (_screen != null && _screen.IsConnected) return true;
            string reason = FreshFailureReason(_screen, null);
            CloseScreenLocked();
            LogDegraded(reason);
            _nextReconnectAt = NowMs() + NextReconnectBackoff();
            return false;
        }

        private void UpdateWatchLocked()
        {
            if (!_store.HasProvisionedCredential)
            {
                AbortWatchLocked();
                return;
            }
            string endpoint;
            try { endpoint = _endpoint.TryRead(); }
            catch { endpoint = null; }
            if (string.IsNullOrEmpty(endpoint))
            {
                AbortWatchLocked();
                LogDegraded("endpoint-missing");
                return;
            }
            string urlBase = KylinEndpointUrl.ToUrlBase(endpoint);
            if (_watch != null && urlBase != _watchUrlBase) AbortWatchLocked();
            if (_watch == null)
            {
                _watchUrlBase = urlBase;
                string hostname;
                try { hostname = _hostnameProvider(); }
                catch { hostname = ""; }
                if (string.IsNullOrWhiteSpace(hostname)) hostname = "unknown";
                KylinIdentityTracker watchIdentities = new KylinIdentityTracker(_replaySessions, _identityStore);
                _watch = new KylinWatchClient(_store, watchIdentities, urlBase, hostname,
                    _transports, _credentials, _generations);
                _nextWatchAt = NowMs();
            }
            if (NowMs() >= _nextWatchAt) StartWatchLocked();
        }

        private void StartWatchLocked()
        {
            if (_watch == null || _activeSession == null || _activePage == null) return;
            if (_watch.InFlight)
            {
                _nextWatchAt = long.MaxValue;
                return;
            }
            KylinWatchClient client = _watch;
            KylinWatchStartResult started;
            try { started = client.BeginWatch(completion => OnWatchCompleted(client, completion)); }
            catch { started = null; }
            if (started != null && started.Status == KylinWatchStartStatus.Started)
            {
                _nextWatchAt = long.MaxValue;
            }
            else
            {
                _nextWatchAt = NowMs() + NextWatchBackoff();
            }
        }

        private void OnWatchCompleted(KylinWatchClient client, WatchV1AttemptCompletion completion)
        {
            if (completion == null) return;
            bool terminal = completion.IsCurrent
                || completion.Kind == WatchV1CompletionKind.Timeout
                || completion.Kind == WatchV1CompletionKind.Aborted;
            if (!terminal)
            {
                lock (_gate)
                {
                    if (object.ReferenceEquals(client, _watch) && !_cancellation.IsCancellationRequested)
                        _nextWatchAt = NowMs() + NextWatchBackoff();
                }
                _wake.Set();
                return;
            }
            lock (_gate)
            {
                if (!object.ReferenceEquals(client, _watch) || _cancellation.IsCancellationRequested) return;
                if (completion.Kind == WatchV1CompletionKind.ValidResponse)
                {
                    _identityRequiresBaseline = false;
                    _offlinePolicy = null;
                }
                if (completion.Kind != WatchV1CompletionKind.Aborted
                    && _activeSession != null && _activePage != null && _screen != null)
                {
                    if (RedrawLocked(ResolvePolicyLocked()))
                    {
                        _nextRedrawAt = NowMs() + Math.Max(1, DefaultRedrawMs);
                        _forceRedraw = false;
                    }
                }
                if (completion.Kind == WatchV1CompletionKind.ValidResponse)
                {
                    _watchBackoff = MinimumBackoff();
                    _nextWatchAt = NowMs();
                    StartWatchLocked();
                }
                else
                {
                    _nextWatchAt = NowMs() + NextWatchBackoff();
                }
            }
            _wake.Set();
        }

        private void HandleNoSessionLocked()
        {
            if (_activeSession != null)
            {
                _identityRequiresBaseline = true;
                _offlinePolicy = null;
            }
            AbortWatchLocked();
            CloseScreenLocked();
            _activeSession = null;
            _activePage = null;
            _activeIdentity = null;
            _recordingSessions.Last = null;
            _sessionKey = "";
            _forceRedraw = true;
        }

        private void AbortWatchLocked()
        {
            KylinWatchClient old = _watch;
            _watch = null;
            _watchUrlBase = null;
            _nextWatchAt = long.MaxValue;
            if (old != null)
            {
                try { old.Abort(); }
                catch { }
            }
        }

        private void CloseScreenLocked()
        {
            IX11Screen old = _screen;
            _screen = null;
            _connection = null;
            if (old != null)
            {
                try { old.Dispose(); }
                catch { }
            }
        }

        private void CaretakerLoop()
        {
            while (!_cancellation.WaitHandle.WaitOne(CaretakerPollMs))
            {
                lock (_gate)
                {
                    if (_screen == null) continue;
                    if (_screen.IsConnected)
                    {
                        try { _screen.Raise(); }
                        catch { }
                    }
                    if (!_screen.IsConnected)
                    {
                        string reason = FreshFailureReason(_screen, null);
                        CloseScreenLocked();
                        LogDegraded(reason);
                        _forceRedraw = true;
                        _nextReconnectAt = NowMs();
                        _wake.Set();
                    }
                }
            }
        }

        private void OnIoError()
        {
            lock (_gate) LogDegraded(IoFailureReason);
        }

        private int NextReconnectBackoff()
        {
            int current = Math.Max(1, _reconnectBackoff);
            _reconnectBackoff = NextBackoff(current);
            return current;
        }

        private int NextWatchBackoff()
        {
            int current = Math.Max(1, _watchBackoff);
            _watchBackoff = NextBackoff(current);
            return current;
        }

        private static int NextBackoff(int current)
        {
            int maximum = Math.Max(1, ReconnectBackoffMaxMs);
            return current >= maximum / 2 ? maximum : Math.Min(maximum, current * 2);
        }

        private static int MinimumBackoff()
        {
            return Math.Max(1, ReconnectBackoffMinMs);
        }

        private static bool EvidenceCaptureEnabled(KylinEvidencePolicy policy, string uninstallKeyHash)
        {
            return policy != null && policy.ScreenshotPolicy != "allow"
                && !string.IsNullOrEmpty(uninstallKeyHash);
        }

        private static string SessionKey(KylinLoginSession session)
        {
            return (session.SessionId ?? "") + "\n" + (session.Username ?? "") + "\n"
                + session.Uid.ToString(CultureInfo.InvariantCulture) + "\n"
                + session.LoginUid.ToString(CultureInfo.InvariantCulture);
        }

        private static string FreshFailureReason(IX11Screen screen, KylinX11Session session)
        {
            string reason = null;
            if (screen != null)
            {
                try { reason = screen.FailureReason; }
                catch { reason = null; }
            }
            if (string.IsNullOrEmpty(reason) && session != null) reason = session.FailureReason;
            return string.IsNullOrEmpty(reason) ? "x11-connect-failed" : reason;
        }

        private void LogActiveLocked(string policy, string username)
        {
            IDictionary<string, string> kv;
            if (!KylinVisualSpec.TryParseKvLines(policy, out kv)) return;
            string policyId;
            string rev;
            if (!kv.TryGetValue("effective_policy_id", out policyId) || string.IsNullOrEmpty(policyId)
                || !kv.TryGetValue("effective_rev", out rev) || string.IsNullOrEmpty(rev)) return;
            try
            {
                _log("NG-KYLIN daemon active user=" + username + " policy=" + policyId + " rev=" + rev);
            }
            catch { }
        }

        private void LogDegraded(string reason)
        {
            if (string.IsNullOrEmpty(reason)) reason = "unknown";
            if (_lastDegraded == reason) return;
            _lastDegraded = reason;
            try { _log("NG-KYLIN daemon degraded " + reason); }
            catch { }
        }

        private long NowMs()
        {
            return _elapsed.ElapsedMilliseconds;
        }

        private static void InstallIoErrorHandler(Action listener)
        {
            // Xlib exits the process after a fatal I/O handler returns. Record the reason only;
            // systemd Restart=always performs recovery. Never attempt a managed reconnect here.
            if (!OperatingSystem.IsLinux()) return;
            lock (IoGate)
            {
                _ioListener = listener;
                if (!_ioHandlerInstalled)
                {
                    try
                    {
                        XSetIOErrorHandler(IoDispatcher);
                        _ioHandlerInstalled = true;
                    }
                    catch (DllNotFoundException) { }
                    catch (EntryPointNotFoundException) { }
                    catch (BadImageFormatException) { }
                }
            }
        }

        private static void RemoveIoErrorHandler(Action listener)
        {
            lock (IoGate)
            {
                if (object.ReferenceEquals(_ioListener, listener)) _ioListener = null;
            }
        }

        private static int DispatchIoError(IntPtr display)
        {
            Action listener;
            lock (IoGate) listener = _ioListener;
            try { if (listener != null) listener(); }
            catch { }
            // Record only: Xlib exits after this returns; systemd Restart=always owns process recovery.
            return 0;
        }

        private sealed class RecordingSessionSource : ILoginSessionSource
        {
            private readonly ILoginSessionSource _inner;
            internal KylinLoginSession Last;
            internal RecordingSessionSource(ILoginSessionSource inner) { _inner = inner; }
            public KylinLoginSession ReadActiveSession()
            {
                Last = _inner.ReadActiveSession();
                return Last;
            }
        }

        private sealed class ReplaySessionSource : ILoginSessionSource
        {
            private readonly RecordingSessionSource _recorded;
            internal ReplaySessionSource(RecordingSessionSource recorded) { _recorded = recorded; }
            public KylinLoginSession ReadActiveSession() { return _recorded.Last; }
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int XIoErrorHandler(IntPtr display);

        [DllImport("libX11.so.6")]
        private static extern IntPtr XSetIOErrorHandler(XIoErrorHandler handler);
    }
}
