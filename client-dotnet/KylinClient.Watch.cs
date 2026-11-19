using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace NetGuard.Kylin
{
    public sealed class KylinCredential
    {
        public KylinCredential()
        {
            DeviceId = "";
            KeyId = "";
            Secret = new byte[0];
        }

        public string DeviceId { get; set; }
        public string KeyId { get; set; }
        public byte[] Secret { get; set; }

        internal KylinCredential Clone()
        {
            return new KylinCredential
            {
                DeviceId = DeviceId,
                KeyId = KeyId,
                Secret = Secret == null ? new byte[0] : (byte[])Secret.Clone()
            };
        }
    }

    public interface IKylinCredentialProvider
    {
        KylinCredential TryRead();
    }

    /// <summary>
    /// Read-only device.credential adapter. The provisioning file is one JSON object
    /// with deviceId/keyId/secretHex (at least 32 bytes). Missing, partial, duplicate,
    /// malformed and short-secret records all fail closed without creating a default.
    /// </summary>
    public sealed class KylinCredentialProvider : IKylinCredentialProvider
    {
        public const int MinSecretBytes = 32;
        private readonly KylinPolicyStore _store;

        public KylinCredentialProvider(KylinPolicyStore store)
        {
            _store = store ?? throw new ArgumentNullException("store");
        }

        public KylinCredential TryRead()
        {
            try
            {
                if (!File.Exists(_store.CredentialPath) || new FileInfo(_store.CredentialPath).Length > 64 * 1024)
                    return null;
                using (JsonDocument document = JsonDocument.Parse(File.ReadAllText(_store.CredentialPath, Encoding.UTF8)))
                {
                    if (document.RootElement.ValueKind != JsonValueKind.Object) return null;
                    HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
                    foreach (JsonProperty property in document.RootElement.EnumerateObject())
                        if (!fields.Add(property.Name)) return null;
                    if (fields.Count != 3 || !fields.SetEquals(new string[] { "deviceId", "keyId", "secretHex" }))
                        return null;
                    JsonElement root = document.RootElement;
                    if (root.GetProperty("deviceId").ValueKind != JsonValueKind.String
                        || root.GetProperty("keyId").ValueKind != JsonValueKind.String
                        || root.GetProperty("secretHex").ValueKind != JsonValueKind.String)
                        return null;
                    string deviceId = root.GetProperty("deviceId").GetString();
                    string keyId = root.GetProperty("keyId").GetString();
                    string secretHex = root.GetProperty("secretHex").GetString();
                    if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(keyId)
                        || string.IsNullOrWhiteSpace(secretHex)) return null;
                    byte[] secret = ParseHex(secretHex.Trim());
                    if (secret == null || secret.Length < MinSecretBytes) return null;
                    return new KylinCredential
                    {
                        DeviceId = deviceId.Trim(),
                        KeyId = keyId.Trim(),
                        Secret = secret
                    };
                }
            }
            catch { return null; }
        }

        private static byte[] ParseHex(string text)
        {
            if (text.Length == 0 || (text.Length & 1) != 0) return null;
            byte[] bytes = new byte[text.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                int high = Hex(text[i * 2]);
                int low = Hex(text[i * 2 + 1]);
                if (high < 0 || low < 0) return null;
                bytes[i] = (byte)((high << 4) | low);
            }
            return bytes;
        }

        private static int Hex(char value)
        {
            if (value >= '0' && value <= '9') return value - '0';
            if (value >= 'a' && value <= 'f') return value - 'a' + 10;
            if (value >= 'A' && value <= 'F') return value - 'A' + 10;
            return -1;
        }
    }

    public interface IKylinWatchTransportFactory
    {
        IWatchV1Transport Create(KylinCredential credential);
    }

    /// <summary>Uses the existing shared APM transport for both production and fake wires.</summary>
    public sealed class KylinApmTransportFactory : IKylinWatchTransportFactory
    {
        private readonly IWatchV1TimeStore _timeStore;
        private readonly IWatchV1HttpWire _wire;
        private readonly IWatchV1WallClock _wall;
        private readonly IWatchV1UptimeClock _uptime;
        private readonly WatchV1ProcessIdentity _processIdentity;

        public KylinApmTransportFactory(IWatchV1TimeStore timeStore, IWatchV1HttpWire wire = null,
            IWatchV1WallClock wallClock = null, WatchV1ProcessIdentity processIdentity = null,
            IWatchV1UptimeClock uptime = null)
        {
            _timeStore = timeStore ?? throw new ArgumentNullException("timeStore");
            _wire = wire;
            _wall = wallClock ?? new WatchV1UtcWallClock();
            _uptime = uptime ?? new WatchV1UptimeClock();
            _processIdentity = processIdentity ?? new WatchV1ProcessIdentity();
        }

        public IWatchV1Transport Create(KylinCredential credential)
        {
            if (credential == null) throw new ArgumentNullException("credential");
            return new WatchV1ApmTransport(_wire ?? new WatchV1HttpWebRequestWire(),
                credential.KeyId, credential.Secret, _wall,
                new WatchV1TimeRecovery(_uptime, _timeStore), _processIdentity);
        }
    }

    /// <summary>Durable non-secret trusted-time high water in the machine data root.</summary>
    public sealed class KylinWatchTimeStore : IWatchV1TimeStore
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly IPosixPermissions _permissions;

        public KylinWatchTimeStore(KylinPolicyStore policyStore, IPosixPermissions permissions = null)
        {
            if (policyStore == null) throw new ArgumentNullException("policyStore");
            TimePath = Path.Combine(policyStore.MachineDataRoot, "watch-time-v1.txt");
            _permissions = permissions ?? new NativePosixPermissions();
        }

        public string TimePath { get; private set; }

        public WatchV1TimeRecord Load()
        {
            if (!File.Exists(TimePath)) return null;
            return WatchV1TimeRecord.Decode(File.ReadAllText(TimePath, Utf8));
        }

        public void Save(WatchV1TimeRecord record)
        {
            if (record == null) throw new ArgumentNullException("record");
            byte[] bytes = Utf8.GetBytes(WatchV1TimeRecord.Encode(record));
            Directory.CreateDirectory(Path.GetDirectoryName(TimePath));
            string temporary = TimePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    _permissions.SetMode(temporary, KylinPolicyStore.CredentialMode);
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
                File.Move(temporary, TimePath, true);
                _permissions.SetMode(TimePath, KylinPolicyStore.CredentialMode);
            }
            catch
            {
                try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                throw;
            }
        }
    }

    public enum KylinWatchStartStatus
    {
        Started = 0,
        AlreadyInFlight = 1,
        CredentialRequired = 2,
        IdentityUnresolved = 3,
        TransportUnavailable = 4
    }

    public sealed class KylinWatchStartResult
    {
        internal KylinWatchStartResult(KylinWatchStartStatus status, WatchV1Attempt attempt)
        {
            Status = status;
            Attempt = attempt;
        }

        public KylinWatchStartStatus Status { get; private set; }
        public WatchV1Attempt Attempt { get; private set; }
    }

    /// <summary>
    /// Kylin Watch gate and operation owner. The shared APM transport is the only
    /// request/signature implementation. This class reserves an operation before
    /// identity work, rejects concurrent retries, and uses operation identity (not
    /// callback arrival order) to ignore every stale completion.
    /// </summary>
    public sealed class KylinWatchClient
    {
        private readonly KylinPolicyStore _policies;
        private readonly KylinIdentityTracker _identities;
        private readonly IKylinCredentialProvider _credentials;
        private readonly IKylinWatchTransportFactory _transportFactory;
        private readonly string _urlBase;
        private readonly string _hostname;
        private readonly object _gate = new object();
        private readonly object _beginGate = new object();
        private Operation _inFlight;
        private IWatchV1Transport _transport;
        private KylinCredential _credential;
        private KylinIdentity _fence;
        private WatchV1Tuple _applied = new WatchV1Tuple();
        private long _nextOperation;

        public KylinWatchClient(KylinPolicyStore policies, KylinIdentityTracker identities,
            string urlBase, string hostname, IKylinWatchTransportFactory transportFactory,
            IKylinCredentialProvider credentials = null)
        {
            _policies = policies ?? throw new ArgumentNullException("policies");
            _identities = identities ?? throw new ArgumentNullException("identities");
            if (string.IsNullOrWhiteSpace(urlBase)) throw new ArgumentException("urlBase is required", "urlBase");
            if (string.IsNullOrWhiteSpace(hostname)) throw new ArgumentException("hostname is required", "hostname");
            _urlBase = urlBase;
            _hostname = hostname;
            _credentials = credentials ?? new KylinCredentialProvider(policies);
            _transportFactory = transportFactory ?? new KylinApmTransportFactory(new KylinWatchTimeStore(policies));
        }

        public bool InFlight { get { lock (_gate) { return _inFlight != null; } } }

        public KylinWatchStartResult BeginWatch(Action<WatchV1AttemptCompletion> onCompleted = null)
        {
            lock (_beginGate)
            {
                Operation operation;
                lock (_gate)
                {
                    if (_inFlight != null) return Result(KylinWatchStartStatus.AlreadyInFlight);
                    operation = new Operation(++_nextOperation, onCompleted);
                    _inFlight = operation;
                }

                KylinCredential credential = null;
                try { credential = _credentials.TryRead(); }
                catch { credential = null; }
                if (credential == null)
                {
                    lock (_gate)
                    {
                        _transport = null;
                        _credential = null;
                        _fence = null;
                        _applied = new WatchV1Tuple();
                        // Persist the baseline too: otherwise a later provisioning
                        // read would make the previous-user cache visible again.
                        try { _policies.SavePolicy(KylinPolicyStore.SafeBaseline); } catch { }
                    }
                    return Finish(operation, KylinWatchStartStatus.CredentialRequired);
                }

                KylinIdentity identity = null;
                try { identity = _identities.ReadCurrent(credential.DeviceId, _hostname, true); }
                catch { identity = null; }
                if (identity == null || !identity.Resolved || !identity.Provisioned || identity.IdentityGeneration < 1)
                    return Finish(operation, KylinWatchStartStatus.IdentityUnresolved);

                try
                {
                    lock (_gate)
                    {
                        bool first = _fence == null;
                        bool changed = !first && (!_fence.SameFenceIdentity(identity)
                            || _fence.IdentityGeneration != identity.IdentityGeneration);
                        if (first) _applied = ReadAppliedTuple();
                        if (changed)
                        {
                            _applied = new WatchV1Tuple();
                            _policies.SavePolicy(KylinPolicyStore.SafeBaseline);
                        }
                        _fence = identity.Clone();
                        if (_transport == null || !SameCredential(_credential, credential))
                        {
                            _transport = _transportFactory.Create(credential);
                            _credential = credential.Clone();
                        }
                        operation.Transport = _transport;
                        operation.Call = BuildCall(identity, _applied);
                    }

                    WatchV1Attempt attempt = operation.Transport.Begin(operation.Call,
                        completion => Complete(operation, completion));
                    bool current;
                    lock (_gate)
                    {
                        operation.Attempt = attempt;
                        current = object.ReferenceEquals(_inFlight, operation);
                    }
                    if (!current)
                    {
                        try { operation.Transport.AbortCurrent(); } catch { }
                    }
                    return new KylinWatchStartResult(KylinWatchStartStatus.Started, attempt);
                }
                catch { return Finish(operation, KylinWatchStartStatus.TransportUnavailable); }
            }
        }

        public KylinWatchStartResult Retry(Action<WatchV1AttemptCompletion> onCompleted = null)
        {
            return BeginWatch(onCompleted);
        }

        public void Abort()
        {
            Operation operation;
            lock (_gate)
            {
                operation = _inFlight;
                _inFlight = null;
            }
            if (operation != null && operation.Transport != null)
            {
                try { operation.Transport.AbortCurrent(); } catch { }
            }
        }

        private void Complete(Operation operation, WatchV1AttemptCompletion completion)
        {
            lock (_gate)
            {
                if (!object.ReferenceEquals(_inFlight, operation)) return;
                try
                {
                    if (completion.Kind == WatchV1CompletionKind.ValidResponse && completion.Response != null)
                    {
                        if (completion.Response.Status == 200 && !string.IsNullOrEmpty(completion.Response.Kv))
                        {
                            _policies.SavePolicy(completion.Response.Kv);
                            _applied = CloneTuple(completion.Response.Tuple);
                        }
                        else if (string.Equals(completion.Response.ErrorCode, "device_revoked", StringComparison.Ordinal))
                        {
                            _policies.SavePolicy(KylinPolicyStore.SafeBaseline);
                            _applied = new WatchV1Tuple();
                        }
                    }
                }
                catch { /* A local write failure never authorizes a stale/new identity. */ }
                _inFlight = null;
            }
            if (operation.Callback != null)
            {
                try { operation.Callback(completion); } catch { }
            }
        }

        private KylinWatchStartResult Finish(Operation operation, KylinWatchStartStatus status)
        {
            lock (_gate) { if (object.ReferenceEquals(_inFlight, operation)) _inFlight = null; }
            return Result(status);
        }

        private static KylinWatchStartResult Result(KylinWatchStartStatus status)
        {
            return new KylinWatchStartResult(status, null);
        }

        private WatchV1TransportCall BuildCall(KylinIdentity identity, WatchV1Tuple applied)
        {
            return new WatchV1TransportCall
            {
                Method = "GET",
                Path = "/api/policy/watch",
                UrlBase = _urlBase,
                DeviceId = identity.DeviceId,
                Hostname = identity.Hostname,
                Username = identity.Username,
                SessionId = identity.SessionId,
                LogonId = identity.LogonId,
                IdentityGeneration = identity.IdentityGeneration,
                AppliedTuple = CloneTuple(applied),
                TimeoutMs = 28000,
                Body = new byte[0]
            };
        }

        private WatchV1Tuple ReadAppliedTuple()
        {
            WatchV1Tuple empty = new WatchV1Tuple();
            Dictionary<string, string> fields = new Dictionary<string, string>(StringComparer.Ordinal);
            string policy = _policies.LoadPolicy();
            if (policy == null || policy == KylinPolicyStore.SafeBaseline) return empty;
            string[] lines = policy.Split(new char[] { '\n' }, StringSplitOptions.None);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].TrimEnd('\r');
                if (line.Length == 0) continue;
                int equals = line.IndexOf('=');
                if (equals <= 0 || !fields.TryAdd(line.Substring(0, equals), line.Substring(equals + 1)))
                    return empty;
            }
            string policyId = Value(fields, "effective_policy_id");
            string revText = Value(fields, "effective_rev");
            string hash = Value(fields, "effective_hash");
            long revision;
            if (policyId.Length == 0 || hash.Length == 0
                || !long.TryParse(revText, NumberStyles.None, CultureInfo.InvariantCulture, out revision)
                || revision < 1)
                return empty;
            return new WatchV1Tuple { PolicyId = policyId, EffectiveRev = revision, EffectiveHash = hash };
        }

        private static string Value(Dictionary<string, string> fields, string name)
        {
            string value;
            return fields.TryGetValue(name, out value) && value != null ? value : "";
        }

        private static WatchV1Tuple CloneTuple(WatchV1Tuple tuple)
        {
            return tuple == null ? new WatchV1Tuple() : new WatchV1Tuple
            {
                PolicyId = tuple.PolicyId ?? "",
                EffectiveRev = tuple.EffectiveRev,
                EffectiveHash = tuple.EffectiveHash ?? ""
            };
        }

        private static bool SameCredential(KylinCredential left, KylinCredential right)
        {
            return left != null && right != null
                && string.Equals(left.DeviceId, right.DeviceId, StringComparison.Ordinal)
                && string.Equals(left.KeyId, right.KeyId, StringComparison.Ordinal)
                && WatchV1Crypto.FixedTimeEquals(left.Secret, right.Secret);
        }

        private sealed class Operation
        {
            internal Operation(long id, Action<WatchV1AttemptCompletion> callback)
            {
                Id = id;
                Callback = callback;
            }

            internal readonly long Id;
            internal readonly Action<WatchV1AttemptCompletion> Callback;
            internal IWatchV1Transport Transport;
            internal WatchV1TransportCall Call;
            internal WatchV1Attempt Attempt;
        }
    }
}
