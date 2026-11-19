using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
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
            // Bounded read: a multi-gigabyte trusted-time file in the root-owned
            // machine data root is rejected before any allocation (like the identity
            // and credential readers).
            if (new FileInfo(TimePath).Length > 1024 * 1024) return null;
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

    /// <summary>
    /// One loaded policy-generation record: the owning identityGeneration and
    /// the SHA-256 digest of the exact policy bytes its writer published.
    /// Generation 0 with an empty digest is the fail-closed value for every
    /// missing, invalid, oversized or unbound record.
    /// </summary>
    public sealed class KylinPolicyGenerationRecord
    {
        internal KylinPolicyGenerationRecord(long identityGeneration, string policyDigest)
        {
            IdentityGeneration = identityGeneration;
            PolicyDigest = policyDigest;
        }

        public long IdentityGeneration { get; private set; }
        public string PolicyDigest { get; private set; }
    }

    /// <summary>
    /// Durable binding between the policy cache, the identityGeneration that
    /// owns it and the exact content of the bytes it was published with (the
    /// Kylin equivalent of the Windows cache.IdentityGeneration, plus a
    /// cross-process content fence). A separate strict, bounded, atomic 0600
    /// non-secret sidecar under the machine data root; the signed policy.cache
    /// bytes are never altered. Zero (or a missing/invalid/unbound record)
    /// means the cache is bound to no identity: it is a permanent mismatch for
    /// every resolved generation, and a record is trusted only when its digest
    /// equals the digest of the current policy bytes.
    /// </summary>
    public sealed class KylinPolicyGenerationStore
    {
        public const long Unowned = 0;
        public const int MaxRecordBytes = 256;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly IPosixPermissions _permissions;

        public KylinPolicyGenerationStore(KylinPolicyStore policyStore, IPosixPermissions permissions = null)
        {
            if (policyStore == null) throw new ArgumentNullException("policyStore");
            GenerationPath = Path.Combine(policyStore.MachineDataRoot, "policy-generation-v1.json");
            _permissions = permissions ?? new NativePosixPermissions();
        }

        public string GenerationPath { get; private set; }

        /// <summary>
        /// SHA-256 (lowercase hex) over the exact UTF-8 bytes of the policy
        /// text. The digest uses the same strict no-BOM encoding KylinPolicyStore
        /// writes, so every writer and every reader derives one digest for one
        /// policy content; no single-writer assumption is required.
        /// </summary>
        public static string ComputePolicyDigest(string policyText)
        {
            if (policyText == null) throw new ArgumentNullException("policyText");
            byte[] bytes = new UTF8Encoding(false, true).GetBytes(policyText);
            using (SHA256 sha = SHA256.Create())
            {
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            }
        }

        /// <summary>
        /// The owning generation and published-content digest, or generation 0
        /// with an empty digest when the record is missing, invalid, oversized
        /// or missing either strict field.
        /// </summary>
        public KylinPolicyGenerationRecord Load()
        {
            try
            {
                if (!File.Exists(GenerationPath)) return Unbound();
                if (new FileInfo(GenerationPath).Length > MaxRecordBytes) return Unbound();
                using (JsonDocument document = JsonDocument.Parse(File.ReadAllText(GenerationPath, Utf8)))
                {
                    if (document.RootElement.ValueKind != JsonValueKind.Object) return Unbound();
                    bool sawGeneration = false;
                    bool sawDigest = false;
                    foreach (JsonProperty property in document.RootElement.EnumerateObject())
                    {
                        if (string.Equals(property.Name, "identityGeneration", StringComparison.Ordinal))
                        {
                            if (sawGeneration) return Unbound();
                            sawGeneration = true;
                        }
                        else if (string.Equals(property.Name, "policyDigest", StringComparison.Ordinal))
                        {
                            if (sawDigest) return Unbound();
                            sawDigest = true;
                        }
                        else return Unbound();
                    }
                    if (!sawGeneration || !sawDigest) return Unbound();
                    JsonElement generationValue = document.RootElement.GetProperty("identityGeneration");
                    JsonElement digestValue = document.RootElement.GetProperty("policyDigest");
                    long generation;
                    string digest;
                    if (generationValue.ValueKind != JsonValueKind.Number
                        || !generationValue.TryGetInt64(out generation) || generation < 0)
                        return Unbound();
                    if (digestValue.ValueKind != JsonValueKind.String) return Unbound();
                    digest = digestValue.GetString();
                    if (!IsLowercaseHex64(digest)) return Unbound();
                    return new KylinPolicyGenerationRecord(generation, digest);
                }
            }
            catch { return Unbound(); }
        }

        /// <summary>
        /// ONE atomic single-value write; any failure leaves the previous
        /// record untouched. The marker is only valid for the exact policy
        /// content its caller published, so every writer must supply the digest
        /// of the bytes it wrote.
        /// </summary>
        public void Save(long generation, string policyDigest)
        {
            if (generation < 0) throw new ArgumentOutOfRangeException("generation");
            if (policyDigest == null) throw new ArgumentNullException("policyDigest");
            if (!IsLowercaseHex64(policyDigest))
                throw new ArgumentException("policyDigest must be exactly 64 lowercase hex characters", "policyDigest");
            byte[] bytes = Utf8.GetBytes("{\"identityGeneration\":"
                + generation.ToString(CultureInfo.InvariantCulture)
                + ",\"policyDigest\":\"" + policyDigest + "\"}");
            Directory.CreateDirectory(Path.GetDirectoryName(GenerationPath));
            string temporary = GenerationPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    _permissions.SetMode(temporary, KylinPolicyStore.CredentialMode);
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
                File.Move(temporary, GenerationPath, true);
                _permissions.SetMode(GenerationPath, KylinPolicyStore.CredentialMode);
            }
            catch
            {
                try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                throw;
            }
        }

        private static KylinPolicyGenerationRecord Unbound()
        {
            return new KylinPolicyGenerationRecord(0, "");
        }

        private static bool IsLowercaseHex64(string text)
        {
            if (text == null || text.Length != 64) return false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            }
            return true;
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
        private readonly KylinPolicyGenerationStore _generations;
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
        private bool _cacheUncertain;

        public KylinWatchClient(KylinPolicyStore policies, KylinIdentityTracker identities,
            string urlBase, string hostname, IKylinWatchTransportFactory transportFactory,
            IKylinCredentialProvider credentials = null, KylinPolicyGenerationStore generations = null)
        {
            _policies = policies ?? throw new ArgumentNullException("policies");
            _identities = identities ?? throw new ArgumentNullException("identities");
            if (string.IsNullOrWhiteSpace(urlBase)) throw new ArgumentException("urlBase is required", "urlBase");
            if (string.IsNullOrWhiteSpace(hostname)) throw new ArgumentException("hostname is required", "hostname");
            _urlBase = urlBase;
            _hostname = hostname;
            _credentials = credentials ?? new KylinCredentialProvider(policies);
            _transportFactory = transportFactory ?? new KylinApmTransportFactory(new KylinWatchTimeStore(policies));
            _generations = generations ?? new KylinPolicyGenerationStore(policies);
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
                        // Persist the unowned marker BEFORE the baseline, and
                        // attempt both even if the first fails: otherwise a later
                        // provisioning read would make the previous-user cache
                        // visible again. A failed baseline write then leaves a
                        // marker bound to no identity, so no later reader (in this
                        // or any other process) can trust the leftover policy
                        // bytes after a restart. Any failure of either durable
                        // write leaves the cache untrusted: the in-memory flag
                        // forces a proven SafeBaseline+marker write before the
                        // next request in this process.
                        bool scrubFailed = false;
                        try
                        {
                            _generations.Save(KylinPolicyGenerationStore.Unowned,
                                KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline));
                        }
                        catch { scrubFailed = true; }
                        try { _policies.SavePolicy(KylinPolicyStore.SafeBaseline); }
                        catch { scrubFailed = true; }
                        _cacheUncertain = scrubFailed;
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
                        // Read the marker and the current policy once: the trust
                        // decision uses exactly this pair, and tuple parsing
                        // reuses the already-read policy instead of a second
                        // unverified read. The cache is trusted only when the
                        // marker names the resolved generation AND its digest
                        // equals the digest of the current policy bytes: a
                        // marker is valid only for the exact content its writer
                        // published, so cross-process interleaving of the two
                        // independent atomic writes, a crash between them and a
                        // read-side race all leave a mismatch that fails closed.
                        KylinPolicyGenerationRecord marker = _generations.Load();
                        string policy = _policies.LoadPolicy();
                        string currentDigest = KylinPolicyGenerationStore.ComputePolicyDigest(policy);
                        bool markerMatches = marker.IdentityGeneration == identity.IdentityGeneration
                            && string.Equals(marker.PolicyDigest, currentDigest, StringComparison.Ordinal);
                        bool changed = first
                            ? (!markerMatches || _cacheUncertain)
                            : (!_fence.SameFenceIdentity(identity)
                                || _fence.IdentityGeneration != identity.IdentityGeneration
                                || !markerMatches
                                || _cacheUncertain);
                        if (first && !changed) _applied = ParseAppliedTuple(policy);
                        if (changed)
                        {
                            // The durable policy is bound to the identityGeneration
                            // AND the exact content of the bytes published with the
                            // marker. A missing/invalid/mismatched marker is never
                            // trusted: reset to the baseline, persist the new
                            // binding, and request with the empty tuple. The
                            // baseline write precedes the marker write, so any
                            // partial failure leaves a digest or generation
                            // mismatch that fails closed on the next read. This
                            // covers both the same-process identity change and the
                            // first BeginWatch after a restart.
                            _applied = new WatchV1Tuple();
                            try
                            {
                                _policies.SavePolicy(KylinPolicyStore.SafeBaseline);
                                _generations.Save(identity.IdentityGeneration,
                                    KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline));
                            }
                            catch
                            {
                                // Recovery did not complete: no request may leave
                                // until a proven baseline+marker pair is durable.
                                _cacheUncertain = true;
                                throw;
                            }
                            _cacheUncertain = false;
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
                if (!completion.IsCurrent
                    && completion.Kind != WatchV1CompletionKind.Timeout
                    && completion.Kind != WatchV1CompletionKind.Aborted)
                {
                    // Watch v1 completion contract (and the Windows supervisor's
                    // tracked-not-current gate): a content completion delivered
                    // IsCurrent == false for the still-tracked operation - the
                    // total-timeout raced a late response - is a stale drop. Retire
                    // the operation and invoke the callback, but never persist KV,
                    // revoke the baseline, adopt a tuple or advance identity.
                    _inFlight = null;
                }
                else
                {
                    try
                    {
                        if (completion.Kind == WatchV1CompletionKind.ValidResponse && completion.Response != null)
                        {
                            if (completion.Response.Status == 200 && !string.IsNullOrEmpty(completion.Response.Kv))
                            {
                                // Fixed order: policy bytes first, then the marker
                                // binding the owning identityGeneration to the exact
                                // content of those bytes, then the in-memory tuple.
                                // The marker is only valid for the content its
                                // writer published, so a failed or interleaved write
                                // leaves a digest mismatch that fails closed on the
                                // next BeginWatch instead of offering this tuple.
                                _policies.SavePolicy(completion.Response.Kv);
                                _generations.Save(operation.Call.IdentityGeneration,
                                    KylinPolicyGenerationStore.ComputePolicyDigest(completion.Response.Kv));
                                _applied = CloneTuple(completion.Response.Tuple);
                            }
                            else if (string.Equals(completion.Response.ErrorCode, "device_revoked", StringComparison.Ordinal))
                            {
                                _policies.SavePolicy(KylinPolicyStore.SafeBaseline);
                                _generations.Save(operation.Call.IdentityGeneration,
                                    KylinPolicyGenerationStore.ComputePolicyDigest(KylinPolicyStore.SafeBaseline));
                                _applied = new WatchV1Tuple();
                            }
                        }
                    }
                    catch
                    {
                        // A local policy/marker persistence failure leaves the
                        // cache untrusted: no request may carry the pre-failure
                        // tuple until a proven SafeBaseline+marker pair is durable.
                        _cacheUncertain = true;
                        _applied = new WatchV1Tuple();
                    }
                    _inFlight = null;
                }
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

        /// <summary>
        /// Parses the applied tuple from the policy text that was already read
        /// and digest-verified for this trust decision; the cache's bytes are
        /// never re-read unverified.
        /// </summary>
        private static WatchV1Tuple ParseAppliedTuple(string policy)
        {
            WatchV1Tuple empty = new WatchV1Tuple();
            if (policy == null || policy == KylinPolicyStore.SafeBaseline) return empty;
            Dictionary<string, string> fields = new Dictionary<string, string>(StringComparer.Ordinal);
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
