// Watch v1 immutable effective policy snapshots: the NGPOL1 canonical model,
// its SHA-256 effective hash, the flat/KV/top-level tuple projections, and the
// independent legacy int32/FNV-1a compatibility pair.
//
// Shared source contract: this file must compile with the .NET Framework 3.5
// C# 3 compiler (build_all.bat server target) and with the .NET 8 server
// projects. No Task/async/await, no System.Text.Json, and no post-.NET 3.5
// APIs. Everything below is pure ASCII.
//
// Design (spec section 5.2):
//   - EffectivePolicyV1Projector.Project turns one completed-inheritance
//     effective flat (the output of Program.BuildEffectiveFlat) into an
//     immutable snapshot: PolicyId/EffectiveRev/EffectiveHash/FlatJson/Kv/
//     Identity plus the legacy int32 rev / FNV-1a hash pair.
//   - EffectiveHash is "sha256:" + lowercase hex of SHA-256 over the NGPOL1
//     canonical bytes (WatchV1Canonical.PolicyBytes) of the typed model. The
//     model keeps only the declared business fields of the flat model;
//     revision fields, hit counters, update timestamps, local HMAC values,
//     and unrelated asset fields are excluded, so pure formatting changes,
//     process restarts, and KV/JSON representation differences never change
//     the hash. NGPOL1 sorts keys by UTF-8 bytes, so key order never matters.
//   - lineSpacing is the only decimal-protocol field. NGPOL1 has no decimal
//     type, so it is carried as its canonical "0.##" invariant string - the
//     exact text both BuildEffectiveFlat and BuildPolicyKvText emit - instead
//     of rounding it into an integer.
//   - Anything that cannot be represented exactly fails the publish instead
//     of being guessed: non-integer floats in integer fields, NaN/Infinity,
//     nested or unknown values, revision metadata inside the projector input,
//     non-FNV legacy hashes, and flat/KV projections over 4 MiB.
//   - The legacy policyRev/policyHash (flat) and policy_rev/policy_hash (KV)
//     fields keep their legacy int32/FNV semantics, are carried as explicit
//     inputs, and never carry or alias the effective tuple.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public sealed class WatchV1PublishException : Exception
{
    public WatchV1PublishException(string message) : base(message) { }
    public WatchV1PublishException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>
/// The device identity binding a snapshot belongs to. Identity is never part
/// of the policy model, so rebinding identity with unchanged policy content
/// keeps the effective hash and only raises the revision.
/// </summary>
public sealed class WatchV1IdentityBinding
{
    private readonly string _deviceId;
    private readonly string _hostname;
    private readonly string _username;
    private readonly long _sessionId;
    private readonly long _logonId;
    private readonly long _identityGeneration;

    public WatchV1IdentityBinding(string deviceId, string hostname, string username,
        long sessionId, long logonId, long identityGeneration)
    {
        _deviceId = deviceId == null ? "" : deviceId.Trim();
        _hostname = hostname == null ? "" : hostname.Trim();
        _username = username == null ? "" : username.Trim();
        if (_deviceId.Length == 0)
            throw new WatchV1PublishException("identity binding requires a deviceId");
        if (sessionId < 0)
            throw new WatchV1PublishException("identity sessionId must not be negative");
        if (logonId < 0)
            throw new WatchV1PublishException("identity logonId must not be negative");
        if (identityGeneration < 0)
            throw new WatchV1PublishException("identityGeneration must not be negative");
        _sessionId = sessionId;
        _logonId = logonId;
        _identityGeneration = identityGeneration;
    }

    public string DeviceId { get { return _deviceId; } }
    public string Hostname { get { return _hostname; } }
    public string Username { get { return _username; } }
    public long SessionId { get { return _sessionId; } }
    public long LogonId { get { return _logonId; } }
    public long IdentityGeneration { get { return _identityGeneration; } }
}

/// <summary>
/// The immutable typed effective policy model. Values are only string, bool,
/// Int64, or null - exactly what WatchV1Canonical.PolicyBytes supports. The
/// constructor defensively copies the fields and never exposes the mutable
/// dictionary: Fields is a read-only projection whose mutation members always
/// throw, so no caller can drift CanonicalBytes/EffectiveHash after Project.
/// </summary>
public sealed class WatchV1PolicyModel
{
    private readonly string _policyId;
    private readonly IDictionary<string, object> _fields;
    private readonly ReadOnlyFieldDictionary _readOnlyFields;

    internal WatchV1PolicyModel(string policyId, IDictionary<string, object> fields)
    {
        _policyId = policyId;
        _fields = new Dictionary<string, object>(fields, StringComparer.Ordinal);
        _readOnlyFields = new ReadOnlyFieldDictionary(_fields);
    }

    public string PolicyId { get { return _policyId; } }
    public IDictionary<string, object> Fields { get { return _readOnlyFields; } }

    public byte[] CanonicalBytes
    {
        get { return WatchV1Canonical.PolicyBytes(ToPolicy()); }
    }

    internal WatchV1Policy ToPolicy()
    {
        WatchV1Policy policy = new WatchV1Policy();
        policy.PolicyId = _policyId;
        foreach (KeyValuePair<string, object> item in _fields) policy.Fields[item.Key] = item.Value;
        return policy;
    }

    // C# 3 read-only IDictionary projection: reads delegate to the frozen
    // dictionary, every mutation member throws NotSupportedException.
    private sealed class ReadOnlyFieldDictionary : IDictionary<string, object>
    {
        private readonly IDictionary<string, object> _inner;

        internal ReadOnlyFieldDictionary(IDictionary<string, object> inner)
        {
            _inner = inner;
        }

        public object this[string key]
        {
            get { return _inner[key]; }
            set { throw new NotSupportedException("WatchV1PolicyModel fields are read-only"); }
        }

        public int Count { get { return _inner.Count; } }
        public bool IsReadOnly { get { return true; } }
        public ICollection<string> Keys { get { return _inner.Keys; } }
        public ICollection<object> Values { get { return _inner.Values; } }

        public void Add(string key, object value)
        {
            throw new NotSupportedException("WatchV1PolicyModel fields are read-only");
        }

        public void Add(KeyValuePair<string, object> item)
        {
            throw new NotSupportedException("WatchV1PolicyModel fields are read-only");
        }

        public void Clear()
        {
            throw new NotSupportedException("WatchV1PolicyModel fields are read-only");
        }

        public bool Contains(KeyValuePair<string, object> item) { return _inner.Contains(item); }
        public bool ContainsKey(string key) { return _inner.ContainsKey(key); }
        public void CopyTo(KeyValuePair<string, object>[] array, int arrayIndex)
        {
            _inner.CopyTo(array, arrayIndex);
        }

        public IEnumerator<KeyValuePair<string, object>> GetEnumerator() { return _inner.GetEnumerator(); }
        IEnumerator IEnumerable.GetEnumerator() { return ((IEnumerable)_inner).GetEnumerator(); }

        public bool Remove(string key)
        {
            throw new NotSupportedException("WatchV1PolicyModel fields are read-only");
        }

        public bool Remove(KeyValuePair<string, object> item)
        {
            throw new NotSupportedException("WatchV1PolicyModel fields are read-only");
        }

        public bool TryGetValue(string key, out object value)
        {
            return _inner.TryGetValue(key, out value);
        }
    }
}

/// <summary>
/// One immutable effective policy projection. FlatJson carries the business
/// flat plus the legacy policyRev/policyHash pair and the effective tuple; Kv
/// is the legacy policy_cache.txt projection of that flat plus the
/// effective_policy_id/effective_rev/effective_hash lines. The Flat*/Kv*
/// accessors are re-extracted from the generated text so callers can prove the
/// projections really carry the tuple.
/// </summary>
public sealed class EffectivePolicyV1Snapshot
{
    private readonly string _policyId;
    private readonly long _effectiveRev;
    private readonly string _effectiveHash;
    private readonly string _flatJson;
    private readonly string _kv;
    private readonly WatchV1IdentityBinding _identity;
    private readonly WatchV1PolicyModel _model;
    private readonly int _legacyPolicyRev;
    private readonly string _legacyPolicyHash;
    private readonly string _flatEffectivePolicyId;
    private readonly string _flatEffectiveRev;
    private readonly string _flatEffectiveHash;
    private readonly string _kvEffectivePolicyId;
    private readonly string _kvEffectiveRev;
    private readonly string _kvEffectiveHash;

    internal EffectivePolicyV1Snapshot(string policyId, long effectiveRev, string effectiveHash,
        string flatJson, string kv, WatchV1IdentityBinding identity, WatchV1PolicyModel model,
        int legacyPolicyRev, string legacyPolicyHash,
        string flatEffectivePolicyId, string flatEffectiveRev, string flatEffectiveHash,
        string kvEffectivePolicyId, string kvEffectiveRev, string kvEffectiveHash)
    {
        _policyId = policyId;
        _effectiveRev = effectiveRev;
        _effectiveHash = effectiveHash;
        _flatJson = flatJson;
        _kv = kv;
        _identity = identity;
        _model = model;
        _legacyPolicyRev = legacyPolicyRev;
        _legacyPolicyHash = legacyPolicyHash;
        _flatEffectivePolicyId = flatEffectivePolicyId;
        _flatEffectiveRev = flatEffectiveRev;
        _flatEffectiveHash = flatEffectiveHash;
        _kvEffectivePolicyId = kvEffectivePolicyId;
        _kvEffectiveRev = kvEffectiveRev;
        _kvEffectiveHash = kvEffectiveHash;
    }

    public string PolicyId { get { return _policyId; } }
    public long EffectiveRev { get { return _effectiveRev; } }
    public string EffectiveHash { get { return _effectiveHash; } }
    public string FlatJson { get { return _flatJson; } }
    public string Kv { get { return _kv; } }
    public WatchV1IdentityBinding Identity { get { return _identity; } }
    public WatchV1PolicyModel Model { get { return _model; } }
    public int LegacyPolicyRev { get { return _legacyPolicyRev; } }
    public string LegacyPolicyHash { get { return _legacyPolicyHash; } }
    public string FlatEffectivePolicyId { get { return _flatEffectivePolicyId; } }
    public string FlatEffectiveRev { get { return _flatEffectiveRev; } }
    public string FlatEffectiveHash { get { return _flatEffectiveHash; } }
    public string KvEffectivePolicyId { get { return _kvEffectivePolicyId; } }
    public string KvEffectiveRev { get { return _kvEffectiveRev; } }
    public string KvEffectiveHash { get { return _kvEffectiveHash; } }
}

public static class EffectivePolicyV1Projector
{
    /// <summary>Spec section 6.1: policy responses are at most 4 MiB.</summary>
    public const int MaxResponseBytes = 4 * 1024 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

    private const int KindString = 0;
    private const int KindNumber = 1;
    private const int KindBool = 2;
    private const int KindNull = 3;

    // The only decimal-protocol field of the flat model (see BuildEffectiveFlat:
    // lineSpacing is a decimal protocol and must not be rounded into an integer).
    private static readonly string[] DecimalFields = new string[] { "lineSpacing" };

    // Keys that may appear alongside the business fields but never enter the
    // model: the per-build update timestamp, per-policy hit counters, local
    // HMAC values, and unrelated asset columns (spec section 5.2 exclusions).
    private static readonly string[] ExcludedFields = new string[] {
        "updatedAt",
        "Hits", "hits", "HitCount", "hitCount", "policyHits",
        "Hmac", "hmac", "LocalHmac", "localHmac",
        "DeviceId", "Hostname", "Ip", "Mac", "Username", "EmpId", "Department",
        "Os", "OsVersion", "AgentVersion", "ScreenshotPolicy", "Status", "TamperCount",
        "FirstSeen", "LastHeartbeat", "LastSeen", "Group", "LastHealthJson",
        "HealthUpdatedAt", "LastErrorAt", "ErrorCount24h", "ExpectedRev", "AppliedRev", "AppliedHash"
    };

    // Revision/hash metadata never belongs in the projector input: the flat must
    // be the pre-meta effective flat, and the effective tuple is built here.
    private static readonly string[] RevisionFields = new string[] {
        "policyId", "policyRev", "policyHash", "policyUpdatedAt",
        "effectivePolicyId", "effectiveRev", "effectiveHash",
        "policy_rev", "policy_hash", "effective_policy_id", "effective_rev", "effective_hash"
    };

    // The optional business field: BuildEffectiveFlat omits badgeHoverAction
    // when neither the override nor the base flat declares it.
    private const string OptionalField = "badgeHoverAction";

    private static readonly HashSet<string> StringFieldNames;
    private static readonly HashSet<string> IntegerFieldNames;
    private static readonly HashSet<string> DecimalFieldNames;
    private static readonly HashSet<string> BoolFieldNames;
    private static readonly HashSet<string> ExcludedFieldNames;
    private static readonly HashSet<string> RevisionFieldNames;

    static EffectivePolicyV1Projector()
    {
        // Reuse the live flat schema of WatermarkServer.cs so the projector and
        // the legacy projections can never drift apart.
        StringFieldNames = new HashSet<string>(NetGuard.Server.Program.FlatStringFields, StringComparer.Ordinal);
        IntegerFieldNames = new HashSet<string>(NetGuard.Server.Program.FlatNumberFields, StringComparer.Ordinal);
        BoolFieldNames = new HashSet<string>(NetGuard.Server.Program.FlatBoolFields, StringComparer.Ordinal);
        DecimalFieldNames = new HashSet<string>(DecimalFields, StringComparer.Ordinal);
        foreach (string field in DecimalFields) IntegerFieldNames.Remove(field);
        ExcludedFieldNames = new HashSet<string>(ExcludedFields, StringComparer.Ordinal);
        RevisionFieldNames = new HashSet<string>(RevisionFields, StringComparer.Ordinal);
    }

    /// <summary>
    /// Project one completed-inheritance effective flat (BuildEffectiveFlat
    /// output) into an immutable snapshot. Throws WatchV1PublishException when
    /// the content cannot be represented exactly; nothing is guessed.
    /// </summary>
    public static EffectivePolicyV1Snapshot Project(string policyId, long effectiveRev,
        string effectiveFlatJson, int legacyPolicyRev, string legacyPolicyHash,
        WatchV1IdentityBinding identity)
    {
        return Project(policyId, effectiveRev, effectiveFlatJson, legacyPolicyRev,
            legacyPolicyHash, identity, null);
    }

    /// <summary>
    /// Task 4 recovery path: exemptFields (null = strict, the behavior of every existing
    /// caller) names recovery fields that are skipped whether absent or present, so a
    /// pre-feature effective flat projects to exactly its OLD canonical model and
    /// effectiveHash. The publisher owns the only non-null set; everything else about the
    /// projection stays strict.
    /// </summary>
    internal static EffectivePolicyV1Snapshot Project(string policyId, long effectiveRev,
        string effectiveFlatJson, int legacyPolicyRev, string legacyPolicyHash,
        WatchV1IdentityBinding identity, HashSet<string> exemptFields)
    {
        if (identity == null) throw new WatchV1PublishException("identity binding is required");
        ValidatePolicyId(policyId);
        if (effectiveRev < 0)
            throw new WatchV1PublishException("effectiveRev must not be negative");
        if (legacyPolicyRev < 0)
            throw new WatchV1PublishException("legacyPolicyRev must not be negative");
        ValidateLegacyPolicyHash(legacyPolicyHash);
        if (effectiveFlatJson == null)
            throw new WatchV1PublishException("effectiveFlatJson is required");

        Dictionary<string, object> fields = BuildModelFields(ParseFlatTokens(effectiveFlatJson), exemptFields);
        WatchV1PolicyModel model = new WatchV1PolicyModel(policyId, fields);

        byte[] canonical = model.CanonicalBytes;
        string effectiveHash = "sha256:" + HexLower(Sha256(canonical));

        string flatJson = AppendMeta(effectiveFlatJson, legacyPolicyRev, legacyPolicyHash,
            policyId, effectiveRev, effectiveHash);
        string kv = BuildKv(flatJson, policyId, effectiveRev, effectiveHash);
        EnforceSizeLimit("flat", flatJson);
        EnforceSizeLimit("kv", kv);

        // Re-extract the tuple from the generated text: the accessors prove the
        // projections really carry it instead of trusting the inputs.
        List<FlatToken> flatTokens = ParseFlatTokens(flatJson);
        string flatEffectivePolicyId = RequireStringToken(flatTokens, "effectivePolicyId");
        string flatEffectiveRev = RequireNumberToken(flatTokens, "effectiveRev");
        string flatEffectiveHash = RequireStringToken(flatTokens, "effectiveHash");
        if (flatEffectivePolicyId != policyId || flatEffectiveHash != effectiveHash ||
            flatEffectiveRev != effectiveRev.ToString(CultureInfo.InvariantCulture))
            throw new WatchV1PublishException("flat projection lost the effective tuple");

        string kvEffectivePolicyId = KvValue(kv, "effective_policy_id");
        string kvEffectiveRev = KvValue(kv, "effective_rev");
        string kvEffectiveHash = KvValue(kv, "effective_hash");
        if (kvEffectivePolicyId != policyId || kvEffectiveHash != effectiveHash ||
            kvEffectiveRev != effectiveRev.ToString(CultureInfo.InvariantCulture))
            throw new WatchV1PublishException("KV projection lost the effective tuple");

        return new EffectivePolicyV1Snapshot(policyId, effectiveRev, effectiveHash, flatJson, kv,
            identity, model, legacyPolicyRev, legacyPolicyHash,
            flatEffectivePolicyId, flatEffectiveRev, flatEffectiveHash,
            kvEffectivePolicyId, kvEffectiveRev, kvEffectiveHash);
    }

    // --- model construction -------------------------------------------------

    private static Dictionary<string, object> BuildModelFields(List<FlatToken> tokens, HashSet<string> exemptFields)
    {
        Dictionary<string, object> fields = new Dictionary<string, object>(StringComparer.Ordinal);
        for (int i = 0; i < tokens.Count; i++)
        {
            FlatToken token = tokens[i];
            if (RevisionFieldNames.Contains(token.Key))
                throw new WatchV1PublishException(
                    "effective flat must not contain revision metadata: " + token.Key);
            if (ExcludedFieldNames.Contains(token.Key)) continue;
            if (exemptFields != null && exemptFields.Contains(token.Key)) continue;
            if (StringFieldNames.Contains(token.Key)) { fields[token.Key] = StringValue(token); continue; }
            if (IntegerFieldNames.Contains(token.Key)) { fields[token.Key] = IntegerValue(token); continue; }
            if (DecimalFieldNames.Contains(token.Key)) { fields[token.Key] = DecimalValue(token); continue; }
            if (BoolFieldNames.Contains(token.Key)) { fields[token.Key] = BoolValue(token); continue; }
            throw new WatchV1PublishException("unknown effective flat field: " + token.Key);
        }
        RequireField(fields, StringFieldNames, exemptFields);
        RequireField(fields, IntegerFieldNames, exemptFields);
        RequireField(fields, DecimalFieldNames, exemptFields);
        RequireField(fields, BoolFieldNames, exemptFields);
        return fields;
    }

    private static void RequireField(Dictionary<string, object> fields, HashSet<string> declared,
        HashSet<string> exemptFields)
    {
        foreach (string key in declared)
        {
            if (!fields.ContainsKey(key) && key != OptionalField &&
                (exemptFields == null || !exemptFields.Contains(key)))
                throw new WatchV1PublishException("effective flat is missing required field: " + key);
        }
    }

    private static object StringValue(FlatToken token)
    {
        if (token.Kind == KindNull) return null;
        if (token.Kind != KindString)
            throw new WatchV1PublishException("field " + token.Key + " must be a JSON string");
        // Spec 5.2: empty values project to null.
        return token.Text.Length == 0 ? null : token.Text;
    }

    private static object IntegerValue(FlatToken token)
    {
        if (token.Kind != KindNumber)
            throw new WatchV1PublishException("field " + token.Key + " must be a JSON number");
        if (token.Text.IndexOf('.') >= 0)
            throw new WatchV1PublishException("field " + token.Key +
                " must be an integer, not a non-integer float: " + token.Text);
        long value;
        if (!long.TryParse(token.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
            throw new WatchV1PublishException("field " + token.Key +
                " is not a canonical Int64 integer: " + token.Text);
        return value;
    }

    private static object DecimalValue(FlatToken token)
    {
        if (token.Kind != KindNumber)
            throw new WatchV1PublishException("field " + token.Key + " must be a JSON number");
        double value;
        if (!double.TryParse(token.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out value))
            throw new WatchV1PublishException("field " + token.Key + " is not a decimal: " + token.Text);
        if (double.IsNaN(value) || double.IsInfinity(value))
            throw new WatchV1PublishException("field " + token.Key + " is NaN or Infinity: " + token.Text);
        return value.ToString("0.##", CultureInfo.InvariantCulture);
    }

    private static object BoolValue(FlatToken token)
    {
        if (token.Kind != KindBool)
            throw new WatchV1PublishException("field " + token.Key + " must be a JSON boolean");
        return token.Text == "true";
    }

    // --- flat and KV projections -------------------------------------------

    private static string AppendMeta(string flatJson, int legacyPolicyRev, string legacyPolicyHash,
        string policyId, long effectiveRev, string effectiveHash)
    {
        string meta = "\"policyRev\":" + legacyPolicyRev.ToString(CultureInfo.InvariantCulture) +
            ",\"policyHash\":\"" + (legacyPolicyHash == null ? "" : legacyPolicyHash) + "\"" +
            ",\"effectivePolicyId\":\"" + JsonEscapeText(policyId) + "\"" +
            ",\"effectiveRev\":" + effectiveRev.ToString(CultureInfo.InvariantCulture) +
            ",\"effectiveHash\":\"" + effectiveHash + "\"";
        string trimmed = flatJson.Trim();
        // ParseFlatTokens has already proven the input is one flat JSON object.
        string head = trimmed.Substring(0, trimmed.Length - 1).TrimEnd();
        if (head.EndsWith(",", StringComparison.Ordinal)) head = head.Substring(0, head.Length - 1);
        if (head.Trim().Length <= 1) return "{" + meta + "}";
        return head + "," + meta + "}";
    }

    private static string BuildKv(string flatJson, string policyId, long effectiveRev, string effectiveHash)
    {
        string kv = NetGuard.Server.Program.BuildPolicyKvText(flatJson);
        if (kv == null || kv.Length == 0 ||
            !kv.StartsWith("# NetGuard server policy", StringComparison.Ordinal))
            throw new WatchV1PublishException("legacy KV projection failed");
        StringBuilder text = new StringBuilder(kv.Length + 96);
        text.Append(kv);
        // Same line ending the legacy lines use (AppendLine), so the KV stays
        // uniform on Windows (.NET 3.5) and on Kylin (net8).
        text.Append("effective_policy_id=").Append(policyId).Append(Environment.NewLine);
        text.Append("effective_rev=").Append(effectiveRev.ToString(CultureInfo.InvariantCulture))
            .Append(Environment.NewLine);
        text.Append("effective_hash=").Append(effectiveHash).Append(Environment.NewLine);
        return text.ToString();
    }

    private static void EnforceSizeLimit(string label, string text)
    {
        int bytes = StrictUtf8.GetByteCount(text);
        if (bytes > MaxResponseBytes)
            throw new WatchV1PublishException(label + " projection is " + bytes +
                " bytes, over the " + MaxResponseBytes + " byte limit");
    }

    // --- generated-text extraction ------------------------------------------

    private static string RequireStringToken(List<FlatToken> tokens, string key)
    {
        FlatToken token = FindToken(tokens, key);
        if (token == null || token.Kind != KindString)
            throw new WatchV1PublishException("flat projection is missing field: " + key);
        return token.Text;
    }

    private static string RequireNumberToken(List<FlatToken> tokens, string key)
    {
        FlatToken token = FindToken(tokens, key);
        if (token == null || token.Kind != KindNumber || token.Text.IndexOf('.') >= 0)
            throw new WatchV1PublishException("flat projection is missing integer field: " + key);
        long value;
        if (!long.TryParse(token.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
            throw new WatchV1PublishException("flat projection field is not a canonical integer: " + key);
        return token.Text;
    }

    private static FlatToken FindToken(List<FlatToken> tokens, string key)
    {
        for (int i = 0; i < tokens.Count; i++)
        {
            if (tokens[i].Key == key) return tokens[i];
        }
        return null;
    }

    private static string KvValue(string kv, string key)
    {
        string prefix = key + "=";
        string value = null;
        int index = 0;
        while (index <= kv.Length)
        {
            int end = kv.IndexOf('\n', index);
            string line = (end < 0 ? kv.Substring(index) : kv.Substring(index, end - index));
            line = line.TrimEnd('\r');
            if (line.StartsWith(prefix, StringComparison.Ordinal))
            {
                if (value != null)
                    throw new WatchV1PublishException("KV projection has a duplicate field: " + key);
                value = line.Substring(prefix.Length);
            }
            if (end < 0) break;
            index = end + 1;
        }
        if (value == null) throw new WatchV1PublishException("KV projection is missing field: " + key);
        return value;
    }

    // --- validation ----------------------------------------------------------

    /// <summary>
    /// Task 4 recovery classification: parses the flat with the strict tokenizer and
    /// reports whether it declares NONE of the given keys. A flat that declares even one
    /// of them (or fails to parse) is not a pre-feature flat.
    /// </summary>
    internal static bool StrictlyLacksFields(string flatJson, HashSet<string> keys)
    {
        List<FlatToken> tokens = ParseFlatTokens(flatJson);
        for (int i = 0; i < tokens.Count; i++)
            if (keys.Contains(tokens[i].Key)) return false;
        return true;
    }

    /// <summary>
    /// 办公优先水印 Task 1 recovery classification: parses the flat with the strict
    /// tokenizer and reports whether it DECLARES the given key. An unparseable flat
    /// never declares anything.
    /// </summary>
    internal static bool StrictlyDeclaresField(string flatJson, string key)
    {
        List<FlatToken> tokens = ParseFlatTokens(flatJson);
        for (int i = 0; i < tokens.Count; i++)
            if (tokens[i].Key == key) return true;
        return false;
    }

    private static void ValidatePolicyId(string policyId)
    {
        if (policyId == null || policyId.Length == 0)
            throw new WatchV1PublishException("policyId is required");
        for (int i = 0; i < policyId.Length; i++)
        {
            char c = policyId[i];
            if (c < ' ' || c == 0x7f || c == '"' || c == '\\' ||
                (c >= 0xD800 && c <= 0xDFFF))
                throw new WatchV1PublishException(
                    "policyId contains a character that cannot be projected");
        }
    }

    private static void ValidateLegacyPolicyHash(string legacyPolicyHash)
    {
        if (legacyPolicyHash == null)
            throw new WatchV1PublishException(
                "legacyPolicyHash is required (empty when no legacy hash exists)");
        if (legacyPolicyHash.Length == 0) return;
        if (legacyPolicyHash.Length != 16)
            throw new WatchV1PublishException(
                "legacyPolicyHash must be the 16 character FNV-1a X16 form, never the SHA-256 namespace");
        for (int i = 0; i < legacyPolicyHash.Length; i++)
        {
            char c = legacyPolicyHash[i];
            if ((c < '0' || c > '9') && (c < 'A' || c > 'F'))
                throw new WatchV1PublishException(
                    "legacyPolicyHash must be the 16 character FNV-1a X16 form, never the SHA-256 namespace");
        }
    }

    private static string JsonEscapeText(string value)
    {
        return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private static byte[] Sha256(byte[] bytes)
    {
        using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(bytes);
    }

    private static string HexLower(byte[] bytes)
    {
        StringBuilder text = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; i++)
            text.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
        return text.ToString();
    }

    // --- strict flat JSON tokenizer ------------------------------------------
    //
    // The effective flat is machine-generated single-level JSON, but templates
    // are arbitrary user text, so strings get the full escape grammar. This
    // parser rejects everything the model cannot represent exactly: nested
    // values, duplicate keys, trailing content, control characters, unpaired
    // surrogates, and non-canonical numbers.

    private sealed class FlatToken
    {
        public string Key;
        public int Kind;
        public string Text;
    }

    private static List<FlatToken> ParseFlatTokens(string json)
    {
        List<FlatToken> tokens = new List<FlatToken>();
        Dictionary<string, object> seen = new Dictionary<string, object>(StringComparer.Ordinal);
        int position = 0;
        SkipWhitespace(json, ref position);
        Expect(json, ref position, '{');
        SkipWhitespace(json, ref position);
        if (position < json.Length && json[position] == '}')
        {
            position++;
        }
        else
        {
            while (true)
            {
                SkipWhitespace(json, ref position);
                if (position >= json.Length || json[position] != '"')
                    throw new WatchV1PublishException("flat field key must be a string");
                string key = ParseString(json, ref position);
                if (seen.ContainsKey(key))
                    throw new WatchV1PublishException("duplicate flat field: " + key);
                seen.Add(key, null);
                SkipWhitespace(json, ref position);
                Expect(json, ref position, ':');
                SkipWhitespace(json, ref position);
                FlatToken token = ParseValue(json, ref position, key);
                token.Key = key;
                tokens.Add(token);
                SkipWhitespace(json, ref position);
                if (position < json.Length && json[position] == ',') { position++; continue; }
                if (position < json.Length && json[position] == '}') { position++; break; }
                throw new WatchV1PublishException("expected ',' or '}' after flat field: " + key);
            }
        }
        SkipWhitespace(json, ref position);
        if (position != json.Length)
            throw new WatchV1PublishException("trailing content after the flat object");
        return tokens;
    }

    private static FlatToken ParseValue(string json, ref int position, string key)
    {
        if (position >= json.Length)
            throw new WatchV1PublishException("missing value for flat field: " + key);
        char current = json[position];
        FlatToken token = new FlatToken();
        if (current == '"')
        {
            token.Kind = KindString;
            token.Text = ParseString(json, ref position);
            return token;
        }
        if (current == '-' || (current >= '0' && current <= '9'))
        {
            token.Kind = KindNumber;
            token.Text = ScanNumber(json, ref position);
            return token;
        }
        if (current == 't') { Literal(json, ref position, "true"); token.Kind = KindBool; token.Text = "true"; return token; }
        if (current == 'f') { Literal(json, ref position, "false"); token.Kind = KindBool; token.Text = "false"; return token; }
        if (current == 'n') { Literal(json, ref position, "null"); token.Kind = KindNull; token.Text = "null"; return token; }
        if (current == '{' || current == '[')
            throw new WatchV1PublishException(
                "nested values are not supported by Watch v1 (field " + key + ")");
        throw new WatchV1PublishException("invalid value for flat field: " + key);
    }

    private static string ScanNumber(string json, ref int position)
    {
        int start = position;
        if (position < json.Length && json[position] == '-') position++;
        int digits = position;
        while (position < json.Length && json[position] >= '0' && json[position] <= '9') position++;
        if (position == digits)
            throw new WatchV1PublishException("flat number has no digits");
        if (position - digits > 1 && json[digits] == '0')
            throw new WatchV1PublishException("flat number has a leading zero");
        if (position < json.Length && json[position] == '.')
        {
            position++;
            int fraction = position;
            while (position < json.Length && json[position] >= '0' && json[position] <= '9') position++;
            if (position == fraction)
                throw new WatchV1PublishException("flat number fraction has no digits");
        }
        return json.Substring(start, position - start);
    }

    private static string ParseString(string json, ref int position)
    {
        Expect(json, ref position, '"');
        StringBuilder value = new StringBuilder();
        while (position < json.Length)
        {
            char current = json[position++];
            if (current == '"') return value.ToString();
            if (current < ' ')
                throw new WatchV1PublishException("unescaped control character in flat string");
            if (current == '\\')
            {
                if (position >= json.Length)
                    throw new WatchV1PublishException("incomplete escape in flat string");
                char escape = json[position++];
                switch (escape)
                {
                    case '"': value.Append('"'); break;
                    case '\\': value.Append('\\'); break;
                    case '/': value.Append('/'); break;
                    case 'b': value.Append('\b'); break;
                    case 'f': value.Append('\f'); break;
                    case 'n': value.Append('\n'); break;
                    case 'r': value.Append('\r'); break;
                    case 't': value.Append('\t'); break;
                    case 'u': AppendUnicodeEscape(json, ref position, value); break;
                    default:
                        throw new WatchV1PublishException("invalid escape in flat string");
                }
                continue;
            }
            if (char.IsHighSurrogate(current))
            {
                if (position >= json.Length || !char.IsLowSurrogate(json[position]))
                    throw new WatchV1PublishException("unpaired high surrogate in flat string");
                value.Append(current);
                value.Append(json[position++]);
                continue;
            }
            if (char.IsLowSurrogate(current))
                throw new WatchV1PublishException("unpaired low surrogate in flat string");
            value.Append(current);
        }
        throw new WatchV1PublishException("unterminated flat string");
    }

    private static void AppendUnicodeEscape(string json, ref int position, StringBuilder value)
    {
        char first = UnicodeEscapeChar(json, ref position);
        if (char.IsHighSurrogate(first))
        {
            if (position + 1 >= json.Length || json[position] != '\\' || json[position + 1] != 'u')
                throw new WatchV1PublishException("high surrogate requires a low surrogate escape");
            position += 2;
            char second = UnicodeEscapeChar(json, ref position);
            if (!char.IsLowSurrogate(second))
                throw new WatchV1PublishException("invalid low surrogate escape");
            value.Append(first);
            value.Append(second);
            return;
        }
        if (char.IsLowSurrogate(first))
            throw new WatchV1PublishException("unpaired low surrogate escape");
        value.Append(first);
    }

    private static char UnicodeEscapeChar(string json, ref int position)
    {
        if (position + 4 > json.Length)
            throw new WatchV1PublishException("incomplete Unicode escape in flat string");
        int value = 0;
        for (int i = 0; i < 4; i++)
        {
            int digit = HexDigit(json[position]);
            if (digit < 0)
                throw new WatchV1PublishException("invalid Unicode escape in flat string");
            position++;
            value = (value << 4) | digit;
        }
        return (char)value;
    }

    private static int HexDigit(char value)
    {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    }

    private static void SkipWhitespace(string json, ref int position)
    {
        while (position < json.Length)
        {
            char current = json[position];
            if (current != ' ' && current != '\t' && current != '\r' && current != '\n') break;
            position++;
        }
    }

    private static void Expect(string json, ref int position, char expected)
    {
        if (position >= json.Length || json[position] != expected)
            throw new WatchV1PublishException("expected '" + expected + "' in the flat object");
        position++;
    }

    private static void Literal(string json, ref int position, string expected)
    {
        if (position + expected.Length > json.Length ||
            string.CompareOrdinal(json, position, expected, 0, expected.Length) != 0)
            throw new WatchV1PublishException("invalid literal in the flat object: expected " + expected);
        position += expected.Length;
    }
}

// ============================================================================
// Task 4: the unified Watch v1 mutation publisher, the durable policy
// generation manifest, and the one-time legacy rebaseline (spec sections 5.3,
// 5.4, and 10.1).
//
//   - WatchV1Publisher owns the global monotonic 64-bit policyGeneration, the
//     per-device effectiveRev map, the per-device legacy compat rev/FNV pair,
//     and the durable generation state under <root>.
//   - Every actual mutation allocates exactly one R, persists the complete new
//     generation (definitions, device bindings, per-device tuples, legacy
//     projection, hash algorithm version, checksum, manifest) through the Task 2
//     durability primitives, atomically replaces the in-memory state, and then
//     notifies the observers (Task 5 subscribes here) with exactly the devices
//     whose tuple or identity binding changed - unrelated devices are never
//     woken. No-ops (identical rewrite, deleting a nonexistent id, display-only
//     changes, pure key rotation, unchanged identity) allocate nothing and
//     notify nobody.
//   - Device bindings are established ONLY by the authenticated v1 watch/rebind
//     paths (Tasks 5-11). The unauthenticated legacy heartbeat never reaches the
//     publisher: its device/hostname/username/ip are self-reported and forgeable
//     (fix round 1 C1).
//   - The manifest is the only commit point. State files are content-addressed
//     by generation, so a crash at any temp-file, replace, or directory-flush
//     point always leaves a complete old or new generation recoverable; a half
//     generation rejects v1 admission while the legacy paths keep working.
//   - A process restart never increases R: Recover reloads the durable state
//     and only republishes when the legacy definitions changed while v1 was
//     down. effectiveHash is always recomputed deterministically from the
//     canonical definitions - never from wall clock time, random salts, or
//     restart counts.
//   - The legacy int32 compat rev does its own checked increment: at most once
//     per legacy-visible mutation, seeded at migration above every legacy rev,
//     never lowered, never wrapped, and the 64-bit effectiveRev is never
//     truncated into it.
//
// Shared source contract: C# 3 / .NET Framework 3.5 and .NET 8. No
// Task/async/await, no System.Text.Json, no post-.NET 3.5 APIs.
// ============================================================================

/// <summary>The server mutation route a publish came from (low-cardinality).</summary>
public enum WatchV1MutationKind
{
    /// <summary>Fleet-wide update, non-saveOnly global save, inheritance recompute, global rollback.</summary>
    GlobalUpdate = 0,
    /// <summary>Targeted upsert including scope narrowing and targeted rollback.</summary>
    TargetedUpsert = 1,
    /// <summary>Both targeted delete routes (console policy delete and targeted release).</summary>
    TargetedDelete = 2,
    /// <summary>Department tag set, modify, and clear.</summary>
    DepartmentChange = 3,
    /// <summary>Batch screenshot mode override over the targeted policies.</summary>
    ScreenshotOverride = 4
}

/// <summary>One actual policy mutation: its route and, for targeted routes, the policy id.</summary>
public sealed class WatchV1Mutation
{
    private readonly WatchV1MutationKind _kind;
    private readonly string _route;
    private readonly string _targetId;

    public WatchV1Mutation(WatchV1MutationKind kind, string route)
        : this(kind, route, "")
    {
    }

    public WatchV1Mutation(WatchV1MutationKind kind, string route, string targetId)
    {
        if (route == null || route.Trim().Length == 0)
            throw new WatchV1PublishException("mutation route is required");
        _kind = kind;
        _route = route.Trim();
        _targetId = targetId == null ? "" : targetId.Trim();
    }

    public WatchV1MutationKind Kind { get { return _kind; } }
    public string Route { get { return _route; } }
    public string TargetId { get { return _targetId; } }
}

/// <summary>
/// The global monotonic 64-bit policy generation (the mutation high-water).
/// A restart never increases it; only an actual mutation does. Never compared
/// against or truncated into the legacy int32 rev namespace.
/// </summary>
public struct PolicyGeneration : IEquatable<PolicyGeneration>
{
    private readonly long _value;

    public PolicyGeneration(long value)
    {
        if (value < 0) throw new WatchV1PublishException("generation must not be negative");
        _value = value;
    }

    public long Value { get { return _value; } }
    public static PolicyGeneration None { get { return new PolicyGeneration(0L); } }

    public bool Equals(PolicyGeneration other)
    {
        return _value == other._value;
    }

    public override bool Equals(object obj)
    {
        return obj is PolicyGeneration && Equals((PolicyGeneration)obj);
    }

    public override int GetHashCode()
    {
        return _value.GetHashCode();
    }

    public override string ToString()
    {
        return _value.ToString(CultureInfo.InvariantCulture);
    }

    public static bool operator ==(PolicyGeneration left, PolicyGeneration right)
    {
        return left._value == right._value;
    }

    public static bool operator !=(PolicyGeneration left, PolicyGeneration right)
    {
        return left._value != right._value;
    }
}

/// <summary>
/// The asset/matching identity of one registered device. Only these inputs are
/// policy matching inputs; a change to any of them is a re-registration that
/// allocates a new revision even when the effective content stays the same.
/// </summary>
public sealed class WatchV1DeviceIdentity
{
    private const int MaxPartLength = 256;

    private readonly string _deviceId;
    private readonly string _hostname;
    private readonly string _username;
    private readonly string _ip;
    private readonly long _sessionId;
    private readonly long _logonId;
    private readonly long _identityGeneration;

    public WatchV1DeviceIdentity(string deviceId, string hostname, string username, string ip,
        long sessionId, long logonId, long identityGeneration)
    {
        string trimmedDeviceId = deviceId == null ? "" : deviceId.Trim();
        if (trimmedDeviceId.Length == 0)
            throw new WatchV1PublishException("identity binding requires a deviceId");
        if (trimmedDeviceId.Length > MaxPartLength)
            throw new WatchV1PublishException("identity deviceId is too long");
        if (sessionId < 0 || logonId < 0 || identityGeneration < 0)
            throw new WatchV1PublishException("identity generation values must not be negative");
        _deviceId = trimmedDeviceId;
        _hostname = BoundedPart(hostname);
        _username = BoundedPart(username);
        _ip = BoundedPart(ip);
        _sessionId = sessionId;
        _logonId = logonId;
        _identityGeneration = identityGeneration;
    }

    public string DeviceId { get { return _deviceId; } }
    public string Hostname { get { return _hostname; } }
    public string Username { get { return _username; } }
    public string Ip { get { return _ip; } }
    public long SessionId { get { return _sessionId; } }
    public long LogonId { get { return _logonId; } }
    public long IdentityGeneration { get { return _identityGeneration; } }

    private static string BoundedPart(string value)
    {
        string trimmed = value == null ? "" : value.Trim();
        if (trimmed.Length > MaxPartLength)
            throw new WatchV1PublishException("identity part is too long");
        return trimmed;
    }
}

/// <summary>One targeted policy definition: id, scope, and the sparse override flat.</summary>
public sealed class WatchV1TargetedDefinition
{
    public string Id { get; set; }
    public string Scope { get; set; }
    public string Flat { get; set; }
}

/// <summary>
/// A complete snapshot of the server's policy definitions: the global flat, the
/// targeted policy list (in resolution order), and the device department tags.
/// The publisher never mutates the caller's collections.
/// </summary>
public sealed class WatchV1Definitions
{
    public string GlobalFlat { get; set; }
    public IList<WatchV1TargetedDefinition> Targeted { get; set; }
    public IDictionary<string, string> DeptTags { get; set; }
}

/// <summary>
/// One device's immutable effective tuple: the v1 64-bit revision/hash pair and
/// the independent legacy int32/FNV compat pair.
/// </summary>
public sealed class WatchV1EffectiveTuple
{
    private readonly string _deviceId;
    private readonly string _policyId;
    private readonly long _effectiveRev;
    private readonly string _effectiveHash;
    private readonly int _legacyRev;
    private readonly string _legacyHash;

    internal WatchV1EffectiveTuple(string deviceId, string policyId, long effectiveRev, string effectiveHash,
        int legacyRev, string legacyHash)
    {
        _deviceId = deviceId;
        _policyId = policyId;
        _effectiveRev = effectiveRev;
        _effectiveHash = effectiveHash;
        _legacyRev = legacyRev;
        _legacyHash = legacyHash;
    }

    public string DeviceId { get { return _deviceId; } }
    public string PolicyId { get { return _policyId; } }
    public long EffectiveRev { get { return _effectiveRev; } }
    public string EffectiveHash { get { return _effectiveHash; } }
    public int LegacyRev { get { return _legacyRev; } }
    public string LegacyHash { get { return _legacyHash; } }
}

/// <summary>
/// The outcome of one Publish/Rebind/MigrateFromLegacy call. AffectedDeviceIds and
/// ChangedDeviceIds are both exactly the devices whose tuple (or, for Rebind, identity
/// binding) actually changed - the wake set - in device stripe order. Unrelated devices
/// are never woken and keep their effectiveRev.
/// </summary>
public sealed class WatchV1PublishResult
{
    private readonly PolicyGeneration _generation;
    private readonly bool _noOp;
    private readonly string[] _affectedDeviceIds;
    private readonly string[] _changedDeviceIds;
    private readonly int _legacyRev;
    private readonly bool _legacyRevAdvanced;

    internal WatchV1PublishResult(PolicyGeneration generation, bool noOp, string[] affectedDeviceIds,
        string[] changedDeviceIds, int legacyRev, bool legacyRevAdvanced)
    {
        _generation = generation;
        _noOp = noOp;
        _affectedDeviceIds = affectedDeviceIds;
        _changedDeviceIds = changedDeviceIds;
        _legacyRev = legacyRev;
        _legacyRevAdvanced = legacyRevAdvanced;
    }

    public PolicyGeneration Generation { get { return _generation; } }
    public bool NoOp { get { return _noOp; } }
    public string[] AffectedDeviceIds { get { return _affectedDeviceIds; } }
    public string[] ChangedDeviceIds { get { return _changedDeviceIds; } }
    public int LegacyRev { get { return _legacyRev; } }
    public bool LegacyRevAdvanced { get { return _legacyRevAdvanced; } }
}

/// <summary>
/// Observer for successful policy generations. Task 5's registry subscribes
/// here to complete pending watches. OnWatchV1Published runs while the
/// publisher lock is held (a Monitor), so an observer may read back into the
/// publisher on its own thread, but it must not block on other threads.
/// </summary>
public interface IWatchV1PublishObserver
{
    void OnWatchV1Published(WatchV1PublishResult result);
}

public sealed class WatchV1Publisher
{
    private const int StateFormatVersion = 1;
    private const int ManifestFormatVersion = 1;
    private const int DeviceStripeCount = 16; // matches WatchV1CredentialStore.ShardCount
    private const int MaxStringLength = 16 * 1024 * 1024;
    private const int MaxDefinitions = 100000;
    private const int MaxDevices = 200000;
    private const string ManifestFileName = "policy-manifest.bin";
    private const string ManifestTempName = "policy-manifest.bin.tmp";
    private const string StateFilePrefix = "policy-state-";
    private const string StateFileSuffix = ".bin";

    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private static readonly WatchV1IdentityBinding ComparisonIdentity =
        new WatchV1IdentityBinding("policy-comparison", "", "", 0, 0, 0);
    private static readonly byte[] StateHeader = new byte[]
    {
        (byte)'N', (byte)'G', (byte)'W', (byte)'P', (byte)'O', (byte)'L', (byte)'1', (byte)'\n'
    };
    private static readonly byte[] ManifestHeader = new byte[]
    {
        (byte)'N', (byte)'G', (byte)'W', (byte)'P', (byte)'M', (byte)'F', (byte)'1', (byte)'\n'
    };

    // ── Task 4 + 办公优先水印 Task 1: pre-feature durable state recovery exemptions ───
    //
    // Persisted pre-feature definitions lack adaptive fields the strict projector now
    // requires, while Recover verifies the old state BEFORE its normal Publish catch-up.
    // These private publisher-owned sets are the ONLY non-null exemptions that ever reach
    // the projector, and there are exactly THREE known legacy shapes - each exempted ONLY
    // for the fields its raw durable GlobalFlat lacks:
    //   1. The OLDER state: GlobalFlat strictly lacks adaptiveScope/adaptivePerf/
    //      adaptiveIntervalMs/serverEndpoint -> exempt all four.
    //   2. The PREVIOUS-version state (办公优先 Task 1): GlobalFlat carries scope/perf and
    //      strictly lacks adaptiveIntervalMs/serverEndpoint -> exempt those two ONLY. A blanket
    //      four-field skip would drop scope/perf from the canonical model and could never
    //      verify the previous-version old hash.
    //   3. The PRE-_ENDPOINT state (server migration feature): GlobalFlat carries
    //      scope/perf/interval and strictly lacks serverEndpoint only -> exempt that one
    //      field ONLY. Any wider skip could never verify the bf1dae7-era old hash.
    // Any other missing/unknown/corrupt field rethrows the strict failure (fail closed) -
    // ordinary corruption and half upgrades are never migratable. No default is injected
    // before old-hash verification; the old state file is never rewritten by the recovery.
    private static readonly HashSet<string> LegacyPreAdaptiveExemptFields = BuildLegacyPreAdaptiveExemptFields();
    private static readonly HashSet<string> LegacyPreIntervalExemptFields = BuildLegacyPreIntervalExemptFields();
    private static readonly HashSet<string> LegacyPreServerEndpointExemptFields = BuildLegacyPreServerEndpointExemptFields();

    private static HashSet<string> BuildLegacyPreAdaptiveExemptFields()
    {
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        fields.Add("adaptiveScope");
        fields.Add("adaptivePerf");
        fields.Add("adaptiveIntervalMs");
        fields.Add("serverEndpoint");
        return fields;
    }

    private static HashSet<string> BuildLegacyPreIntervalExemptFields()
    {
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        fields.Add("adaptiveIntervalMs");
        fields.Add("serverEndpoint");
        return fields;
    }

    private static HashSet<string> BuildLegacyPreServerEndpointExemptFields()
    {
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        fields.Add("serverEndpoint");
        return fields;
    }

    private readonly string _root;
    private readonly IWatchV1Durability _durability;
    private readonly object _sync = new object();
    private readonly List<IWatchV1PublishObserver> _observers = new List<IWatchV1PublishObserver>();
    private GenerationState _state;
    private bool _poisoned;
    private int _observerFaults;

    public WatchV1Publisher(string rootDirectory, IWatchV1Durability durability)
    {
        if (rootDirectory == null || rootDirectory.Trim().Length == 0)
            throw new ArgumentNullException("rootDirectory");
        _root = rootDirectory;
        _durability = durability ?? new WatchV1FileDurability();
    }

    public bool IsUsable
    {
        get { lock (_sync) { return _state != null && !_poisoned; } }
    }

    public PolicyGeneration Generation
    {
        get { lock (_sync) { return _state == null ? PolicyGeneration.None : new PolicyGeneration(_state.Generation); } }
    }

    public int LegacyRev
    {
        get { lock (_sync) { return _state == null ? 0 : _state.LegacyRev; } }
    }

    public int DeviceCount
    {
        get { lock (_sync) { return _state == null ? 0 : _state.Bindings.Count; } }
    }

    public int ObserverFaults
    {
        get { lock (_sync) { return _observerFaults; } }
    }

    public bool HasPersistedState
    {
        get { return File.Exists(Path.Combine(_root, ManifestFileName)); }
    }

    public WatchV1EffectiveTuple LookupEffective(string deviceId)
    {
        if (deviceId == null) return null;
        lock (_sync)
        {
            if (_state == null) return null;
            DeviceTuple tuple;
            if (!_state.Tuples.TryGetValue(deviceId, out tuple)) return null;
            return new WatchV1EffectiveTuple(tuple.DeviceId, tuple.PolicyId, tuple.EffectiveRev,
                tuple.EffectiveHash, tuple.LegacyRev, tuple.LegacyHash);
        }
    }

    /// <summary>
    /// Read-only lookup of one device's stored identity binding (spec 5.1: the fence state -
    /// the accepted binding and its identityGeneration). Returns null when the device is not
    /// bound. The result is a fresh immutable copy built from the durable binding: callers can
    /// never observe or mutate the publisher's internal state through it. Publisher lock only,
    /// so it composes with the registry/fence orders (never the reverse direction).
    /// Task 6 uses this to classify a changed identity after a server restart instead of
    /// failing closed; it never lowers the stored generation, expands a fixed binding, or
    /// mutates anything.
    /// </summary>
    public WatchV1DeviceIdentity LookupBinding(string deviceId)
    {
        if (deviceId == null) return null;
        lock (_sync)
        {
            if (_state == null) return null;
            DeviceBinding binding;
            if (!_state.Bindings.TryGetValue(deviceId, out binding) || binding == null) return null;
            return new WatchV1DeviceIdentity(binding.DeviceId, binding.Hostname, binding.Username,
                binding.Ip, binding.SessionId, binding.LogonId, binding.IdentityGeneration);
        }
    }

    /// <summary>A copied per-device effectiveRev map; mutating it never touches the publisher.</summary>
    public IDictionary<string, WatchV1EffectiveTuple> EffectiveTuples
    {
        get
        {
            Dictionary<string, WatchV1EffectiveTuple> copy =
                new Dictionary<string, WatchV1EffectiveTuple>(StringComparer.Ordinal);
            lock (_sync)
            {
                if (_state == null) return copy;
                foreach (KeyValuePair<string, DeviceTuple> pair in _state.Tuples)
                {
                    copy[pair.Key] = new WatchV1EffectiveTuple(pair.Value.DeviceId, pair.Value.PolicyId,
                        pair.Value.EffectiveRev, pair.Value.EffectiveHash, pair.Value.LegacyRev, pair.Value.LegacyHash);
                }
            }
            return copy;
        }
    }

    public void RegisterObserver(IWatchV1PublishObserver observer)
    {
        if (observer == null) throw new ArgumentNullException("observer");
        lock (_sync) _observers.Add(observer);
    }

    /// <summary>
    /// Cheap rebind pre-check for the authenticated v1 watch/rebind paths: true only when
    /// the identity inputs differ from the stored binding (or the device is new). The
    /// unauthenticated legacy heartbeat never reaches this (fix round 1 C1).
    /// </summary>
    public bool RequiresRebind(WatchV1DeviceIdentity identity)
    {
        if (identity == null) throw new ArgumentNullException("identity");
        lock (_sync)
        {
            if (_state == null || _poisoned) return false;
            DeviceBinding existing;
            if (!_state.Bindings.TryGetValue(identity.DeviceId, out existing)) return true;
            return !existing.SameIdentity(identity);
        }
    }

    /// <summary>
    /// Publish one actual policy mutation. Computes the per-device tuples in
    /// device stripe order from the new definitions, allocates exactly one R,
    /// persists the complete generation, swaps memory, and notifies. A no-op
    /// (identical definitions) allocates nothing.
    /// </summary>
    public WatchV1PublishResult Publish(WatchV1Mutation mutation, WatchV1Definitions definitions)
    {
        if (mutation == null) throw new ArgumentNullException("mutation");
        PreparedDefinitions next = Prepare(definitions);
        lock (_sync)
        {
            RequireUsableState();
            DefinitionKeys nextKeys = BuildKeys(next);
            if (KeysEqual(_state.Keys, nextKeys))
            {
                return new WatchV1PublishResult(new PolicyGeneration(_state.Generation), true,
                    new string[0], new string[0], _state.LegacyRev, false);
            }
            int newLegacyRev;
            try { checked { newLegacyRev = _state.LegacyRev + 1; } }
            catch (OverflowException) { throw new WatchV1PublishException("legacy_rev_exhausted"); }
            long generation = NextGeneration(_state.Generation);

            List<string> deviceOrder = StripeOrderedDeviceIds(_state.Bindings);
            Dictionary<string, DeviceTuple> newTuples = new Dictionary<string, DeviceTuple>(StringComparer.Ordinal);
            List<string> changed = new List<string>();
            for (int i = 0; i < deviceOrder.Count; i++)
            {
                string deviceId = deviceOrder[i];
                DeviceBinding binding = _state.Bindings[deviceId];
                ComputedTuple computed = ComputeTuple(binding, next);
                DeviceTuple stored;
                _state.Tuples.TryGetValue(deviceId, out stored);
                // The change test is the deterministic pair only: the legacy FNV hash covers
                // the raw effective flat, whose updatedAt member the legacy projection always
                // stamps with the wall clock, so it is assigned on change but never used to
                // detect one.
                if (stored != null && stored.PolicyId == computed.PolicyId &&
                    stored.EffectiveHash == computed.EffectiveHash)
                {
                    // Unchanged tuple: the device keeps its effectiveRev and compat rev.
                    newTuples[deviceId] = stored;
                }
                else
                {
                    newTuples[deviceId] = new DeviceTuple(deviceId, computed.PolicyId, generation,
                        computed.EffectiveHash, newLegacyRev, computed.LegacyHash);
                    changed.Add(deviceId);
                }
            }
            // Fix round 1 (I1): the wake set is exactly the devices whose tuple (or, for
            // Rebind, identity binding) actually changed. The old/new scope union is still
            // what gets re-projected (every device is recomputed in stripe order), but
            // unrelated devices are never woken.
            GenerationState newState = new GenerationState(generation, newLegacyRev, next, nextKeys,
                _state.Bindings, newTuples);
            PersistState(newState);
            _state = newState;
            WatchV1PublishResult result = new WatchV1PublishResult(new PolicyGeneration(generation), false,
                changed.ToArray(), changed.ToArray(), newLegacyRev, true);
            NotifyLocked(result);
            return result;
        }
    }

    /// <summary>
    /// Re-register one device's asset/matching identity. An unchanged identity
    /// is a no-op; a changed one allocates exactly one R for that device even
    /// when the effective content is identical, and increments the legacy
    /// compat rev only when the device's effective tuple also changed.
    /// Bindings are established ONLY by the authenticated v1 watch/rebind paths
    /// (Tasks 5-11); the unauthenticated legacy heartbeat must never call this
    /// (fix round 1 C1).
    /// </summary>
    public WatchV1PublishResult Rebind(WatchV1DeviceIdentity identity, WatchV1Definitions definitions)
    {
        if (identity == null) throw new ArgumentNullException("identity");
        PreparedDefinitions next = Prepare(definitions);
        lock (_sync)
        {
            RequireUsableState();
            DeviceBinding existing;
            _state.Bindings.TryGetValue(identity.DeviceId, out existing);
            if (existing != null && existing.SameIdentity(identity))
            {
                return new WatchV1PublishResult(new PolicyGeneration(_state.Generation), true,
                    new string[0], new string[0], _state.LegacyRev, false);
            }
            DefinitionKeys nextKeys = BuildKeys(next);
            long generation = NextGeneration(_state.Generation);
            DeviceBinding binding = new DeviceBinding(identity.DeviceId, identity.Hostname, identity.Username,
                identity.Ip, identity.SessionId, identity.LogonId, identity.IdentityGeneration);
            ComputedTuple computed = ComputeTuple(binding, next);
            DeviceTuple stored;
            _state.Tuples.TryGetValue(identity.DeviceId, out stored);
            // Same deterministic change test as Publish: policyId + effective hash only.
            bool contentChanged = stored == null || stored.PolicyId != computed.PolicyId ||
                stored.EffectiveHash != computed.EffectiveHash;
            // A brand-new device changes nothing an old client can see, so its compat rev
            // is the current counter value; only a known device's resolution/content change
            // is a legacy-visible dynamic rebind and increments the checked counter.
            bool legacyVisible = stored != null && contentChanged;
            int newLegacyRev = _state.LegacyRev;
            if (legacyVisible)
            {
                try { checked { newLegacyRev = _state.LegacyRev + 1; } }
                catch (OverflowException) { throw new WatchV1PublishException("legacy_rev_exhausted"); }
            }
            int tupleLegacyRev = stored == null
                ? newLegacyRev
                : (contentChanged ? newLegacyRev : stored.LegacyRev);
            Dictionary<string, DeviceBinding> newBindings =
                new Dictionary<string, DeviceBinding>(_state.Bindings, StringComparer.Ordinal);
            newBindings[identity.DeviceId] = binding;
            Dictionary<string, DeviceTuple> newTuples =
                new Dictionary<string, DeviceTuple>(_state.Tuples, StringComparer.Ordinal);
            newTuples[identity.DeviceId] = new DeviceTuple(identity.DeviceId, computed.PolicyId, generation,
                computed.EffectiveHash, tupleLegacyRev, computed.LegacyHash);
            GenerationState newState = new GenerationState(generation, newLegacyRev, next, nextKeys,
                newBindings, newTuples);
            PersistState(newState);
            _state = newState;
            string[] one = new string[] { identity.DeviceId };
            WatchV1PublishResult result = new WatchV1PublishResult(new PolicyGeneration(generation), false,
                one, one, newLegacyRev, legacyVisible);
            NotifyLocked(result);
            return result;
        }
    }

    /// <summary>
    /// One-time rebaseline before v1 admission opens (spec 10.1). R starts at
    /// max(existing watch high-water, legacy global rev, every legacy targeted
    /// rev) + 1 and every registered device is stamped with effectiveRev = R.
    /// The migration itself is not legacy-visible, so the compat rev is seeded
    /// above every legacy rev without incrementing.
    /// </summary>
    public WatchV1PublishResult MigrateFromLegacy(WatchV1Definitions definitions,
        IList<WatchV1DeviceIdentity> devices, int legacyGlobalRev, int maxLegacyTargetedRev)
    {
        PreparedDefinitions next = Prepare(definitions);
        if (devices == null) devices = new WatchV1DeviceIdentity[0];
        if (legacyGlobalRev < 0 || maxLegacyTargetedRev < 0)
            throw new WatchV1PublishException("legacy_rev_negative");
        lock (_sync)
        {
            if (_poisoned) throw new WatchV1PublishException("publisher_unavailable");
            long watchHighWater = _state != null ? _state.Generation : ReadManifestGenerationBestEffort();
            int currentLegacyRev = _state != null ? _state.LegacyRev : 0;
            long legacyMax = Math.Max((long)legacyGlobalRev, (long)maxLegacyTargetedRev);
            long generation = NextGeneration(Math.Max(watchHighWater, legacyMax));
            // The compat rev is seeded at the highest rev any old client could have seen and
            // never lowered below the current counter.
            int legacyBase = (int)Math.Min(Math.Max((long)currentLegacyRev, legacyMax), (long)int.MaxValue);
            DefinitionKeys nextKeys = BuildKeys(next);
            Dictionary<string, DeviceBinding> bindings = new Dictionary<string, DeviceBinding>(StringComparer.Ordinal);
            Dictionary<string, DeviceTuple> tuples = new Dictionary<string, DeviceTuple>(StringComparer.Ordinal);
            for (int i = 0; i < devices.Count; i++)
            {
                WatchV1DeviceIdentity identity = devices[i];
                if (identity == null) throw new WatchV1PublishException("definitions_invalid");
                if (bindings.ContainsKey(identity.DeviceId))
                    throw new WatchV1PublishException("duplicate_migration_device");
                DeviceBinding binding = new DeviceBinding(identity.DeviceId, identity.Hostname, identity.Username,
                    identity.Ip, identity.SessionId, identity.LogonId, identity.IdentityGeneration);
                ComputedTuple computed = ComputeTuple(binding, next);
                bindings[identity.DeviceId] = binding;
                tuples[identity.DeviceId] = new DeviceTuple(identity.DeviceId, computed.PolicyId, generation,
                    computed.EffectiveHash, legacyBase, computed.LegacyHash);
            }
            List<string> deviceOrder = StripeOrderedDeviceIds(bindings);
            GenerationState newState = new GenerationState(generation, legacyBase, next, nextKeys, bindings, tuples);
            PersistState(newState);
            _state = newState;
            _poisoned = false;
            WatchV1PublishResult result = new WatchV1PublishResult(new PolicyGeneration(generation), false,
                deviceOrder.ToArray(), deviceOrder.ToArray(), legacyBase, false);
            NotifyLocked(result);
            return result;
        }
    }

    /// <summary>
    /// Restart recovery (spec 5.4). Loads the generation named by the durable
    /// manifest, verifies the state checksum and that every device tuple
    /// reprojects from the canonical definitions, and only then swaps memory.
    /// Any half generation rejects v1 admission (the legacy paths keep working).
    /// A restart with unchanged definitions never increases R.
    /// </summary>
    public void Recover(WatchV1Definitions definitions)
    {
        PreparedDefinitions next = Prepare(definitions);
        lock (_sync)
        {
            if (_state != null) throw new WatchV1PublishException("already_recovered");
            string manifestPath = Path.Combine(_root, ManifestFileName);
            if (!File.Exists(manifestPath)) throw new WatchV1PublishException("recover_no_manifest");
            byte[] manifestBytes;
            try { manifestBytes = File.ReadAllBytes(manifestPath); }
            catch (Exception) { throw new WatchV1PublishException("recover_manifest_unreadable"); }
            long manifestGeneration;
            string stateFileName;
            byte[] stateChecksum;
            ParseManifest(manifestBytes, out manifestGeneration, out stateFileName, out stateChecksum);
            byte[] stateBytes;
            try { stateBytes = File.ReadAllBytes(Path.Combine(_root, stateFileName)); }
            catch (Exception) { throw new WatchV1PublishException("recover_state_unreadable"); }
            if (!BytesEqual(Sha256Of(stateBytes), stateChecksum))
                throw new WatchV1PublishException("recover_checksum_mismatch");
            GenerationState state = ParseState(stateBytes, manifestGeneration);
            // The device map must be consistent with the canonical definitions: every tuple
            // reprojects to exactly its stored hashes, so a committed R can never be served
            // from stale content.
            List<string> deviceOrder = StripeOrderedDeviceIds(state.Bindings);
            for (int i = 0; i < deviceOrder.Count; i++)
            {
                string deviceId = deviceOrder[i];
                DeviceBinding binding = state.Bindings[deviceId];
                DeviceTuple stored = state.Tuples[deviceId];
                // Task 4: a recovered pre-feature generation verifies through its recovery
                // exemption, so the OLD canonical model/effectiveHash it was written with
                // still reprojects (no default is injected before this old-hash check).
                ComputedTuple computed = ComputeTuple(binding, state.Definitions, state.RecoveryExemption);
                // Only the deterministic pair can verify: the legacy FNV hashes the raw
                // effective flat with its wall-clock updatedAt member, so it is restored from
                // the durable state and never recomputed.
                if (computed.PolicyId != stored.PolicyId || computed.EffectiveHash != stored.EffectiveHash)
                    throw new WatchV1PublishException("recover_definition_mismatch");
            }
            _state = state;
            _poisoned = false;
            DeleteOrphanStateFilesLocked(stateFileName);
        }
        // Catch-up: legacy mutations that happened while v1 was down are one actual
        // mutation (one R). With unchanged definitions this is a no-op, so a restart
        // never increases R.
        Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "recovery/catchup"), definitions);
    }

    // --- persistence ---------------------------------------------------------

    private void PersistState(GenerationState state)
    {
        byte[] stateBytes = EncodeState(state);
        byte[] checksum = Sha256Of(stateBytes);
        string stateFinalName = StateFileNameOf(state.Generation);
        string stateFinal = Path.Combine(_root, stateFinalName);
        string stateTemp = stateFinal + ".tmp";
        string manifestFinal = Path.Combine(_root, ManifestFileName);
        string manifestTemp = Path.Combine(_root, ManifestTempName);
        byte[] manifestBytes = EncodeManifest(state.Generation, stateFinalName, checksum);
        try
        {
            // New generation state first: temp file + flush, then the manifest temp file +
            // flush, atomically replace the manifest (the only commit point), then flush the
            // directory (spec 5.4).
            _durability.EnsureDirectory(_root);
            _durability.DeleteFile(stateTemp);
            WriteDurableFile(stateTemp, stateBytes);
            _durability.AtomicReplace(stateTemp, stateFinal);
            _durability.DeleteFile(manifestTemp);
            WriteDurableFile(manifestTemp, manifestBytes);
            _durability.AtomicReplace(manifestTemp, manifestFinal);
            _durability.SyncDirectory(_root);
        }
        catch (Exception ex)
        {
            // Nothing half-published in memory and no observer notified; v1 stays closed
            // until Recover decides which complete generation survives.
            _poisoned = true;
            throw new WatchV1PublishException("persist_failed", ex);
        }
        // Best-effort cleanup of superseded generation files: the new manifest is durable,
        // so a failure here never fails the committed publish.
        DeleteOrphanStateFilesLocked(stateFinalName);
    }

    private void WriteDurableFile(string path, byte[] bytes)
    {
        IWatchV1DurableFile file = null;
        try
        {
            file = _durability.OpenAppend(path);
            file.Append(bytes, 0, bytes.Length);
            file.FlushToDisk();
        }
        finally
        {
            if (file != null) file.Dispose();
        }
    }

    private void DeleteOrphanStateFilesLocked(string keepStateFileName)
    {
        try
        {
            string[] states = Directory.GetFiles(_root, StateFilePrefix + "*" + StateFileSuffix);
            for (int i = 0; i < states.Length; i++)
            {
                if (string.Equals(Path.GetFileName(states[i]), keepStateFileName, StringComparison.Ordinal)) continue;
                _durability.DeleteFile(states[i]);
            }
            string[] temps = Directory.GetFiles(_root, "*.tmp");
            for (int i = 0; i < temps.Length; i++) _durability.DeleteFile(temps[i]);
        }
        catch (Exception)
        {
            // Cleanup is best effort; the manifest still names a complete generation.
        }
    }

    private long ReadManifestGenerationBestEffort()
    {
        try
        {
            string manifestPath = Path.Combine(_root, ManifestFileName);
            if (!File.Exists(manifestPath)) return 0;
            byte[] bytes = File.ReadAllBytes(manifestPath);
            long generation;
            string stateFileName;
            byte[] checksum;
            ParseManifest(bytes, out generation, out stateFileName, out checksum);
            return generation;
        }
        catch (Exception)
        {
            return 0;
        }
    }

    private static string StateFileNameOf(long generation)
    {
        return StateFilePrefix + generation.ToString(CultureInfo.InvariantCulture) + StateFileSuffix;
    }

    private static byte[] EncodeState(GenerationState state)
    {
        List<byte> buffer = new List<byte>(4096);
        AppendBytes(buffer, StateHeader);
        AppendInt32(buffer, StateFormatVersion);
        AppendInt64(buffer, state.Generation);
        AppendInt32(buffer, state.LegacyRev);
        AppendString(buffer, state.Definitions.GlobalFlat);
        AppendInt32(buffer, state.Definitions.Targeted.Count);
        for (int i = 0; i < state.Definitions.Targeted.Count; i++)
        {
            AppendString(buffer, state.Definitions.Targeted[i].Id);
            AppendString(buffer, state.Definitions.Targeted[i].Scope);
            AppendString(buffer, state.Definitions.Targeted[i].Flat);
        }
        AppendInt32(buffer, state.Definitions.DeptTags.Count);
        foreach (KeyValuePair<string, string> pair in state.Definitions.DeptTags)
        {
            AppendString(buffer, pair.Key);
            AppendString(buffer, pair.Value);
        }
        AppendInt32(buffer, state.Bindings.Count);
        foreach (KeyValuePair<string, DeviceBinding> pair in state.Bindings)
        {
            AppendString(buffer, pair.Value.DeviceId);
            AppendString(buffer, pair.Value.Hostname);
            AppendString(buffer, pair.Value.Username);
            AppendString(buffer, pair.Value.Ip);
            AppendInt64(buffer, pair.Value.SessionId);
            AppendInt64(buffer, pair.Value.LogonId);
            AppendInt64(buffer, pair.Value.IdentityGeneration);
        }
        AppendInt32(buffer, state.Tuples.Count);
        foreach (KeyValuePair<string, DeviceTuple> pair in state.Tuples)
        {
            AppendString(buffer, pair.Value.DeviceId);
            AppendString(buffer, pair.Value.PolicyId);
            AppendInt64(buffer, pair.Value.EffectiveRev);
            AppendInt32(buffer, pair.Value.LegacyRev);
            AppendString(buffer, pair.Value.EffectiveHash);
            AppendString(buffer, pair.Value.LegacyHash);
        }
        return buffer.ToArray();
    }

    private static byte[] EncodeManifest(long generation, string stateFileName, byte[] checksum)
    {
        List<byte> buffer = new List<byte>(128);
        AppendBytes(buffer, ManifestHeader);
        AppendInt32(buffer, ManifestFormatVersion);
        AppendInt64(buffer, generation);
        AppendString(buffer, stateFileName);
        AppendBytes(buffer, checksum);
        return buffer.ToArray();
    }

    private static void ParseManifest(byte[] bytes, out long generation, out string stateFileName,
        out byte[] checksum)
    {
        StateReader reader = new StateReader(bytes, "recover_manifest_corrupt");
        reader.Expect(ManifestHeader);
        int version = reader.ReadInt32();
        if (version != ManifestFormatVersion)
            throw new WatchV1PublishException("recover_manifest_corrupt");
        generation = reader.ReadInt64();
        if (generation < 0) throw new WatchV1PublishException("recover_manifest_corrupt");
        stateFileName = reader.ReadString();
        // The manifest may only name its own generation's state file; this also
        // rejects any path escaping the store root.
        if (stateFileName != StateFileNameOf(generation))
            throw new WatchV1PublishException("recover_manifest_corrupt");
        checksum = reader.ReadBytes(32);
        reader.ExpectEnd();
    }

    private GenerationState ParseState(byte[] bytes, long manifestGeneration)
    {
        StateReader reader = new StateReader(bytes, "recover_state_corrupt");
        reader.Expect(StateHeader);
        int version = reader.ReadInt32();
        if (version != StateFormatVersion) throw new WatchV1PublishException("recover_state_corrupt");
        long generation = reader.ReadInt64();
        if (generation != manifestGeneration) throw new WatchV1PublishException("recover_state_corrupt");
        int legacyRev = reader.ReadInt32();
        if (legacyRev < 0) throw new WatchV1PublishException("recover_state_corrupt");
        string globalFlat = reader.ReadString();
        if (globalFlat == null || globalFlat.Trim().Length == 0)
            throw new WatchV1PublishException("recover_state_corrupt");
        int targetedCount = reader.ReadInt32();
        if (targetedCount < 0 || targetedCount > MaxDefinitions)
            throw new WatchV1PublishException("recover_state_corrupt");
        List<PreparedTargeted> targeted = new List<PreparedTargeted>(targetedCount);
        for (int i = 0; i < targetedCount; i++)
        {
            string id = reader.ReadString();
            string scope = reader.ReadString();
            string flat = reader.ReadString();
            if (id == null || id.Trim().Length == 0)
                throw new WatchV1PublishException("recover_state_corrupt");
            targeted.Add(new PreparedTargeted(id, scope, flat));
        }
        int deptCount = reader.ReadInt32();
        if (deptCount < 0 || deptCount > MaxDefinitions)
            throw new WatchV1PublishException("recover_state_corrupt");
        Dictionary<string, string> dept = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < deptCount; i++)
        {
            string deviceId = reader.ReadString();
            string deptValue = reader.ReadString();
            if (deviceId != null && deviceId.Length > 0)
                dept[Lower(deviceId)] = deptValue == null ? "" : deptValue;
        }
        int deviceCount = reader.ReadInt32();
        if (deviceCount < 0 || deviceCount > MaxDevices)
            throw new WatchV1PublishException("recover_state_corrupt");
        Dictionary<string, DeviceBinding> bindings = new Dictionary<string, DeviceBinding>(StringComparer.Ordinal);
        for (int i = 0; i < deviceCount; i++)
        {
            string deviceId = reader.ReadString();
            string hostname = reader.ReadString();
            string username = reader.ReadString();
            string ip = reader.ReadString();
            long sessionId = reader.ReadInt64();
            long logonId = reader.ReadInt64();
            long identityGeneration = reader.ReadInt64();
            if (sessionId < 0 || logonId < 0 || identityGeneration < 0)
                throw new WatchV1PublishException("recover_state_corrupt");
            if (deviceId == null || deviceId.Trim().Length == 0)
                throw new WatchV1PublishException("recover_state_corrupt");
            if (bindings.ContainsKey(deviceId)) throw new WatchV1PublishException("recover_state_corrupt");
            bindings[deviceId] = new DeviceBinding(deviceId, hostname, username, ip,
                sessionId, logonId, identityGeneration);
        }
        int tupleCount = reader.ReadInt32();
        if (tupleCount != deviceCount) throw new WatchV1PublishException("recover_state_corrupt");
        Dictionary<string, DeviceTuple> tuples = new Dictionary<string, DeviceTuple>(StringComparer.Ordinal);
        for (int i = 0; i < tupleCount; i++)
        {
            string deviceId = reader.ReadString();
            string policyId = reader.ReadString();
            long effectiveRev = reader.ReadInt64();
            int tupleLegacyRev = reader.ReadInt32();
            string effectiveHash = reader.ReadString();
            string legacyHash = reader.ReadString();
            if (effectiveRev < 0 || tupleLegacyRev < 0 || effectiveRev > generation)
                throw new WatchV1PublishException("recover_state_corrupt");
            if (!bindings.ContainsKey(deviceId)) throw new WatchV1PublishException("recover_state_corrupt");
            if (tuples.ContainsKey(deviceId)) throw new WatchV1PublishException("recover_state_corrupt");
            tuples[deviceId] = new DeviceTuple(deviceId, policyId, effectiveRev, effectiveHash, tupleLegacyRev, legacyHash);
        }
        reader.ExpectEnd();
        PreparedDefinitions definitions = new PreparedDefinitions(globalFlat, targeted, dept);
        // Task 4 + 办公优先 Task 1 + serverEndpoint: strict first. A persisted legacy generation classifies ONLY
        // as one of the THREE known shapes (its raw durable GlobalFlat strictly lacking exactly
        // the shape's fields) and re-projects with that shape's recovery exemption so its
        // stored tuples verify against the OLD canonical model. Anything else - a half
        // upgrade, a third missing or unknown field - rethrows the strict failure: ordinary
        // corruption is never migratable.
        DefinitionKeys keys;
        HashSet<string> recoveryExemption = null;
        try
        {
            keys = BuildKeys(definitions);
        }
        catch (WatchV1PublishException)
        {
            // Task 5 (Minor): bare `throw;` rethrows the ACTIVE (strict) exception with its
            // original stack; the fail-closed reason is unchanged.
            HashSet<string> legacyExemption = ClassifyLegacyRecoveryExemption(definitions);
            if (legacyExemption == null) throw;
            // Fix round 1 (CA2200): the exempt-retry failure is recorded in a flag and
            // rethrown as a bare `throw;` from THIS catch block. Inside the inner catch the
            // active exception would be the retry failure (the wrong reason); here the
            // still-active exception is the STRICT failure, so the bare throw keeps its
            // original stack and reason. Non-WatchV1PublishException retry failures keep
            // propagating unchanged (fail closed).
            bool retryFailed = true;
            try
            {
                keys = BuildKeys(definitions, legacyExemption);
                retryFailed = false;
            }
            catch (WatchV1PublishException)
            {
                // Deliberately swallowed: the bare `throw;` below rethrows the outer
                // STRICT failure, not this retry failure. The null only satisfies the
                // compiler's definite assignment - a failed retry never falls through
                // past the throw, so the null is never observable.
                keys = null;
            }
            if (retryFailed) throw;
            recoveryExemption = legacyExemption;
        }
        return new GenerationState(generation, legacyRev, definitions, keys, bindings, tuples, recoveryExemption);
    }

    // The legacy classification gate: exactly THREE known shapes, each exempted ONLY for the
    // fields its raw durable GlobalFlat ACTUALLY lacks.
    //   OLDER shape         - lacks scope/perf/interval/serverEndpoint -> exempt all four.
    //   PREVIOUS-interval   - declares scope+perf, lacks interval+endpoint -> exempt those two.
    //   IMMEDIATELY PREVIOUS- declares scope+perf+interval, lacks ONLY serverEndpoint -> exempt endpoint.
    // Anything else (a half upgrade, an unparseable flat, an unknown third missing field)
    // returns null and the STRICT failure rethrows: fail closed.
    private static HashSet<string> ClassifyLegacyRecoveryExemption(PreparedDefinitions definitions)
    {
        try
        {
            if (EffectivePolicyV1Projector.StrictlyLacksFields(definitions.GlobalFlat, LegacyPreAdaptiveExemptFields))
                return LegacyPreAdaptiveExemptFields;
            if (EffectivePolicyV1Projector.StrictlyLacksFields(definitions.GlobalFlat, LegacyPreIntervalExemptFields) &&
                EffectivePolicyV1Projector.StrictlyDeclaresField(definitions.GlobalFlat, "adaptiveScope") &&
                EffectivePolicyV1Projector.StrictlyDeclaresField(definitions.GlobalFlat, "adaptivePerf"))
                return LegacyPreIntervalExemptFields;
            // IMMEDIATELY PREVIOUS bf1dae7: scope/perf/interval are all present and ONLY
            // serverEndpoint is absent. Exempt exactly that one key to verify the old hash,
            // then let normal catch-up add the empty no-migration default atomically.
            if (EffectivePolicyV1Projector.StrictlyLacksFields(definitions.GlobalFlat, LegacyPreServerEndpointExemptFields) &&
                EffectivePolicyV1Projector.StrictlyDeclaresField(definitions.GlobalFlat, "adaptiveScope") &&
                EffectivePolicyV1Projector.StrictlyDeclaresField(definitions.GlobalFlat, "adaptivePerf") &&
                EffectivePolicyV1Projector.StrictlyDeclaresField(definitions.GlobalFlat, "adaptiveIntervalMs"))
                return LegacyPreServerEndpointExemptFields;
        }
        catch (WatchV1PublishException) { return null; }
        catch (Exception) { return null; }
        return null;
    }

    // --- definitions preparation and keys -------------------------------------

    private static PreparedDefinitions Prepare(WatchV1Definitions definitions)
    {
        if (definitions == null) throw new ArgumentNullException("definitions");
        if (definitions.GlobalFlat == null || definitions.GlobalFlat.Trim().Length == 0)
            throw new WatchV1PublishException("definitions_invalid");
        List<PreparedTargeted> targeted = new List<PreparedTargeted>();
        if (definitions.Targeted != null)
        {
            for (int i = 0; i < definitions.Targeted.Count; i++)
            {
                WatchV1TargetedDefinition definition = definitions.Targeted[i];
                if (definition == null) throw new WatchV1PublishException("definitions_invalid");
                if (definition.Id == null || definition.Id.Trim().Length == 0)
                    throw new WatchV1PublishException("definitions_invalid");
                targeted.Add(new PreparedTargeted(definition.Id.Trim(), definition.Scope, definition.Flat));
            }
        }
        Dictionary<string, string> dept = new Dictionary<string, string>(StringComparer.Ordinal);
        if (definitions.DeptTags != null)
        {
            foreach (KeyValuePair<string, string> pair in definitions.DeptTags)
            {
                if (pair.Key == null) continue;
                dept[Lower(pair.Key)] = pair.Value == null ? "" : pair.Value;
            }
        }
        return new PreparedDefinitions(definitions.GlobalFlat, targeted, dept);
    }

    private static DefinitionKeys BuildKeys(PreparedDefinitions definitions)
    {
        return BuildKeys(definitions, null);
    }

    // Task 4: exemptFields != null is the pre-feature recovery projection (see
    // RecoveryExemptFields); every publish/rebind/migration path keeps the strict null.
    private static DefinitionKeys BuildKeys(PreparedDefinitions definitions, HashSet<string> exemptFields)
    {
        // Projects every definition so unrepresentable content fails the publish before a
        // revision is allocated (fail closed: v1 goes down, the legacy path keeps working).
        byte[] globalModel = CanonicalModelBytes("pol-default-01", definitions.GlobalFlat, exemptFields);
        string[] ids = new string[definitions.Targeted.Count];
        string[] scopeKeys = new string[definitions.Targeted.Count];
        byte[][] models = new byte[definitions.Targeted.Count][];
        for (int i = 0; i < definitions.Targeted.Count; i++)
        {
            PreparedTargeted targeted = definitions.Targeted[i];
            ids[i] = targeted.Id;
            scopeKeys[i] = targeted.ScopeKey;
            models[i] = CanonicalModelBytes(targeted.Id,
                NetGuard.Server.Program.BuildEffectiveFlat(targeted.Flat, definitions.GlobalFlat), exemptFields);
        }
        Dictionary<string, string> dept = new Dictionary<string, string>(definitions.DeptTags, StringComparer.Ordinal);
        return new DefinitionKeys(globalModel, ids, scopeKeys, models, dept);
    }

    private static byte[] CanonicalModelBytes(string policyId, string effectiveFlat)
    {
        return CanonicalModelBytes(policyId, effectiveFlat, null);
    }

    private static byte[] CanonicalModelBytes(string policyId, string effectiveFlat, HashSet<string> exemptFields)
    {
        EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(policyId, 0, effectiveFlat, 0,
            NetGuard.Server.Program.ComputePolicyHash(effectiveFlat), ComparisonIdentity, exemptFields);
        return snapshot.Model.CanonicalBytes;
    }

    private static bool KeysEqual(DefinitionKeys left, DefinitionKeys right)
    {
        if (!BytesEqual(left.GlobalModel, right.GlobalModel)) return false;
        if (left.TargetedIds.Length != right.TargetedIds.Length) return false;
        for (int i = 0; i < left.TargetedIds.Length; i++)
        {
            if (left.TargetedIds[i] != right.TargetedIds[i]) return false;
            if (left.TargetedScopeKeys[i] != right.TargetedScopeKeys[i]) return false;
            if (!BytesEqual(left.TargetedModels[i], right.TargetedModels[i])) return false;
        }
        if (left.DeptTags.Count != right.DeptTags.Count) return false;
        foreach (KeyValuePair<string, string> pair in left.DeptTags)
        {
            string value;
            if (!right.DeptTags.TryGetValue(pair.Key, out value) || value != pair.Value) return false;
        }
        return true;
    }

    // --- per-device resolution -------------------------------------------------

    private static ComputedTuple ComputeTuple(DeviceBinding binding, PreparedDefinitions definitions)
    {
        return ComputeTuple(binding, definitions, null);
    }

    // Task 4: exemptFields != null is the pre-feature recovery projection (Recover's old
    // tuple verification); every publish/rebind/migration path keeps the strict null.
    private static ComputedTuple ComputeTuple(DeviceBinding binding, PreparedDefinitions definitions,
        HashSet<string> exemptFields)
    {
        PreparedTargeted matched = MatchPolicy(binding, definitions);
        string policyId = matched != null ? matched.Id : "pol-default-01";
        string effectiveFlat = matched != null
            ? NetGuard.Server.Program.BuildEffectiveFlat(matched.Flat, definitions.GlobalFlat)
            : definitions.GlobalFlat;
        string legacyHash = NetGuard.Server.Program.ComputePolicyHash(effectiveFlat);
        // The revision inputs are placeholders: the hashes never depend on them, and the
        // assigned revisions are stamped by the caller onto the tuple it keeps.
        EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(policyId, 0, effectiveFlat, 0,
            legacyHash, new WatchV1IdentityBinding(binding.DeviceId, binding.Hostname, binding.Username,
                binding.SessionId, binding.LogonId, binding.IdentityGeneration), exemptFields);
        return new ComputedTuple(policyId, snapshot.EffectiveHash, legacyHash);
    }

    // Mirrors NetGuard.Server.Program.ResolveTargetedPolicy exactly (deviceId/host exact,
    // username exact, ip exact, dept tag, longest ip: prefix, longest host: prefix; list
    // order wins inside a pass) over the publisher's own prepared snapshot so the old
    // and new hit sets of a mutation can be computed deterministically.
    private static PreparedTargeted MatchPolicy(DeviceBinding binding, PreparedDefinitions definitions)
    {
        string deviceId = Lower(binding.DeviceId);
        string hostname = Lower(binding.Hostname);
        string username = Lower(binding.Username);
        string ip = Lower(binding.Ip);
        if (deviceId.Length == 0 && hostname.Length == 0 && username.Length == 0 && ip.Length == 0) return null;
        List<PreparedTargeted> list = definitions.Targeted;
        for (int pass = 0; pass < 3; pass++)
        {
            for (int k = 0; k < list.Count; k++)
            {
                PreparedTargeted targeted = list[k];
                string[] tokens = targeted.Tokens;
                if (tokens == null || tokens.Length == 0) continue;
                if (pass == 0 && deviceId.Length > 0 && Array.IndexOf(tokens, deviceId) >= 0) return targeted;
                if (pass == 0 && hostname.Length > 0 && Array.IndexOf(tokens, "host:" + hostname) >= 0) return targeted;
                if (pass == 1 && username.Length > 0 && Array.IndexOf(tokens, username) >= 0) return targeted;
                if (pass == 2 && ip.Length > 0 && Array.IndexOf(tokens, ip) >= 0) return targeted;
            }
        }
        if (deviceId.Length > 0)
        {
            string dept;
            if (definitions.DeptTags.TryGetValue(deviceId, out dept) && dept != null && dept.Trim().Length > 0)
            {
                string deptToken = "dept:" + dept.Trim().ToLowerInvariant();
                for (int k = 0; k < list.Count; k++)
                {
                    if (list[k].Tokens != null && Array.IndexOf(list[k].Tokens, deptToken) >= 0) return list[k];
                }
            }
        }
        if (ip.Length > 0)
        {
            PreparedTargeted best = null;
            int bestLength = -1;
            for (int k = 0; k < list.Count; k++)
            {
                string[] tokens = list[k].Tokens;
                if (tokens == null) continue;
                for (int t = 0; t < tokens.Length; t++)
                {
                    string prefix = PrefixOf(tokens[t], "ip:");
                    if (prefix.Length > 0 && prefix.Length > bestLength &&
                        ip.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        best = list[k];
                        bestLength = prefix.Length;
                    }
                }
            }
            if (best != null) return best;
        }
        if (hostname.Length > 0)
        {
            PreparedTargeted best = null;
            int bestLength = -1;
            for (int k = 0; k < list.Count; k++)
            {
                string[] tokens = list[k].Tokens;
                if (tokens == null) continue;
                for (int t = 0; t < tokens.Length; t++)
                {
                    string prefix = PrefixOf(tokens[t], "host:");
                    if (prefix.Length > 0 && prefix.Length > bestLength &&
                        hostname.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        best = list[k];
                        bestLength = prefix.Length;
                    }
                }
            }
            if (best != null) return best;
        }
        return null;
    }

    private static string PrefixOf(string token, string kind)
    {
        if (string.IsNullOrEmpty(token)) return "";
        if (!token.StartsWith(kind, StringComparison.OrdinalIgnoreCase)) return "";
        return token.Substring(kind.Length).Trim().TrimEnd('*').Trim();
    }

    private static string[] ParseScopeTokens(string scope)
    {
        if (string.IsNullOrEmpty(scope)) return new string[0];
        char[] separators = new char[] { ',', ';', '\n', '\r', '|', ' ' };
        string[] parts = scope.Split(separators, StringSplitOptions.RemoveEmptyEntries);
        List<string> tokens = new List<string>(parts.Length);
        for (int i = 0; i < parts.Length; i++)
        {
            string token = parts[i].Trim().ToLowerInvariant();
            if (token.Length > 0 && !tokens.Contains(token)) tokens.Add(token);
        }
        return tokens.ToArray();
    }

    private static List<string> StripeOrderedDeviceIds(Dictionary<string, DeviceBinding> bindings)
    {
        List<string> ids = new List<string>(bindings.Keys);
        ids.Sort(delegate(string left, string right)
        {
            int leftStripe = WatchV1Fnv.Hash32(left) % DeviceStripeCount;
            int rightStripe = WatchV1Fnv.Hash32(right) % DeviceStripeCount;
            if (leftStripe != rightStripe) return leftStripe.CompareTo(rightStripe);
            return string.CompareOrdinal(left, right);
        });
        return ids;
    }

    private void RequireUsableState()
    {
        if (_state == null) throw new WatchV1PublishException("publisher_not_initialized");
        if (_poisoned) throw new WatchV1PublishException("publisher_unavailable");
    }

    private static long NextGeneration(long current)
    {
        try { checked { return current + 1; } }
        catch (OverflowException) { throw new WatchV1PublishException("generation_exhausted"); }
    }

    private void NotifyLocked(WatchV1PublishResult result)
    {
        for (int i = 0; i < _observers.Count; i++)
        {
            try { _observers[i].OnWatchV1Published(result); }
            catch (Exception ex)
            {
                // Task 5 (Task 4 review ruling): every ObserverFaults change
                // produces a low-cardinality observable log (the reason type
                // only - no secret, no policy plaintext, no device identity).
                // The counter is never silently reset; there is no reset API.
                _observerFaults++;
                LogObserverFault(_observerFaults, ex == null ? "<null>" : ex.GetType().Name);
            }
        }
    }

    /// <summary>
    /// Observable observer-fault sink. Every ObserverFaults change logs
    /// through here with the fault count and the low-cardinality reason
    /// (the exception type name only). The default sink writes to
    /// Console.Error; the host (Task 6 wiring) may replace it once at startup
    /// with the server's structured log. The sink runs INSIDE the publisher
    /// lock, so it must not block and must not take any server lock.
    /// </summary>
    public static Action<int, string> ObserverFaultSink = null;

    private static readonly object ObserverFaultLogLock = new object();

    private static void LogObserverFault(int count, string reason)
    {
        Action<int, string> sink = ObserverFaultSink;
        if (sink != null)
        {
            try { sink(count, reason); }
            catch (Exception) { }
            return;
        }
        try
        {
            lock (ObserverFaultLogLock)
            {
                Console.Error.WriteLine("WATCHV1 observer_fault count=" +
                    count.ToString(CultureInfo.InvariantCulture) + " reason=" + reason);
            }
        }
        catch (Exception) { }
    }

    private static string Lower(string value)
    {
        return value == null ? "" : value.Trim().ToLowerInvariant();
    }

    private static bool BytesEqual(byte[] left, byte[] right)
    {
        if (left.Length != right.Length) return false;
        for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
        return true;
    }

    private static byte[] Sha256Of(byte[] bytes)
    {
        using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(bytes);
    }

    private static void AppendBytes(List<byte> buffer, byte[] bytes)
    {
        for (int i = 0; i < bytes.Length; i++) buffer.Add(bytes[i]);
    }

    private static void AppendInt32(List<byte> buffer, int value)
    {
        buffer.Add((byte)(value & 0xFF));
        buffer.Add((byte)((value >> 8) & 0xFF));
        buffer.Add((byte)((value >> 16) & 0xFF));
        buffer.Add((byte)((value >> 24) & 0xFF));
    }

    private static void AppendInt64(List<byte> buffer, long value)
    {
        AppendInt32(buffer, unchecked((int)(value & 0xFFFFFFFFL)));
        AppendInt32(buffer, unchecked((int)((value >> 32) & 0xFFFFFFFFL)));
    }

    private static void AppendString(List<byte> buffer, string value)
    {
        byte[] bytes = StrictUtf8.GetBytes(value == null ? "" : value);
        AppendInt32(buffer, bytes.Length);
        AppendBytes(buffer, bytes);
    }

    // --- internal state --------------------------------------------------------

    private sealed class PreparedTargeted
    {
        internal readonly string Id;
        internal readonly string Scope;
        internal readonly string Flat;
        internal readonly string[] Tokens;
        internal readonly string ScopeKey;

        internal PreparedTargeted(string id, string scope, string flat)
        {
            Id = id;
            Scope = scope == null ? "" : scope;
            Flat = flat;
            Tokens = ParseScopeTokens(Scope);
            ScopeKey = string.Join("\u0001", Tokens);
        }
    }

    private sealed class PreparedDefinitions
    {
        internal readonly string GlobalFlat;
        internal readonly List<PreparedTargeted> Targeted;
        internal readonly Dictionary<string, string> DeptTags;

        internal PreparedDefinitions(string globalFlat, List<PreparedTargeted> targeted,
            Dictionary<string, string> deptTags)
        {
            GlobalFlat = globalFlat;
            Targeted = targeted;
            DeptTags = deptTags;
        }
    }

    private sealed class DefinitionKeys
    {
        internal readonly byte[] GlobalModel;
        internal readonly string[] TargetedIds;
        internal readonly string[] TargetedScopeKeys;
        internal readonly byte[][] TargetedModels;
        internal readonly Dictionary<string, string> DeptTags;

        internal DefinitionKeys(byte[] globalModel, string[] targetedIds, string[] targetedScopeKeys,
            byte[][] targetedModels, Dictionary<string, string> deptTags)
        {
            GlobalModel = globalModel;
            TargetedIds = targetedIds;
            TargetedScopeKeys = targetedScopeKeys;
            TargetedModels = targetedModels;
            DeptTags = deptTags;
        }
    }

    private sealed class ComputedTuple
    {
        internal readonly string PolicyId;
        internal readonly string EffectiveHash;
        internal readonly string LegacyHash;

        internal ComputedTuple(string policyId, string effectiveHash, string legacyHash)
        {
            PolicyId = policyId;
            EffectiveHash = effectiveHash;
            LegacyHash = legacyHash;
        }
    }

    private sealed class DeviceBinding
    {
        internal readonly string DeviceId;
        internal readonly string Hostname;
        internal readonly string Username;
        internal readonly string Ip;
        internal readonly long SessionId;
        internal readonly long LogonId;
        internal readonly long IdentityGeneration;

        internal DeviceBinding(string deviceId, string hostname, string username, string ip,
            long sessionId, long logonId, long identityGeneration)
        {
            DeviceId = deviceId;
            Hostname = hostname == null ? "" : hostname;
            Username = username == null ? "" : username;
            Ip = ip == null ? "" : ip;
            SessionId = sessionId;
            LogonId = logonId;
            IdentityGeneration = identityGeneration;
        }

        internal bool SameIdentity(WatchV1DeviceIdentity identity)
        {
            return DeviceId == identity.DeviceId && Hostname == identity.Hostname &&
                Username == identity.Username && Ip == identity.Ip &&
                SessionId == identity.SessionId && LogonId == identity.LogonId &&
                IdentityGeneration == identity.IdentityGeneration;
        }
    }

    private sealed class DeviceTuple
    {
        internal readonly string DeviceId;
        internal readonly string PolicyId;
        internal readonly long EffectiveRev;
        internal readonly string EffectiveHash;
        internal readonly int LegacyRev;
        internal readonly string LegacyHash;

        internal DeviceTuple(string deviceId, string policyId, long effectiveRev, string effectiveHash,
            int legacyRev, string legacyHash)
        {
            DeviceId = deviceId;
            PolicyId = policyId;
            EffectiveRev = effectiveRev;
            EffectiveHash = effectiveHash;
            LegacyRev = legacyRev;
            LegacyHash = legacyHash;
        }
    }

    private sealed class GenerationState
    {
        internal readonly long Generation;
        internal readonly int LegacyRev;
        internal readonly PreparedDefinitions Definitions;
        internal readonly DefinitionKeys Keys;
        internal readonly Dictionary<string, DeviceBinding> Bindings;
        internal readonly Dictionary<string, DeviceTuple> Tuples;
        // Task 4: non-null ONLY on a recovered pre-feature generation - the recovery
        // exemption its Keys were projected with, so Recover's tuple verification and
        // ComputeTuple reproduce the OLD canonical model/effectiveHash. The normal
        // Publish catch-up immediately replaces this state with a strict one.
        internal readonly HashSet<string> RecoveryExemption;

        internal GenerationState(long generation, int legacyRev, PreparedDefinitions definitions,
            DefinitionKeys keys, Dictionary<string, DeviceBinding> bindings,
            Dictionary<string, DeviceTuple> tuples)
            : this(generation, legacyRev, definitions, keys, bindings, tuples, null)
        {
        }

        internal GenerationState(long generation, int legacyRev, PreparedDefinitions definitions,
            DefinitionKeys keys, Dictionary<string, DeviceBinding> bindings,
            Dictionary<string, DeviceTuple> tuples, HashSet<string> recoveryExemption)
        {
            Generation = generation;
            LegacyRev = legacyRev;
            Definitions = definitions;
            Keys = keys;
            Bindings = bindings;
            Tuples = tuples;
            RecoveryExemption = recoveryExemption;
        }
    }

    /// <summary>
    /// Strict little-endian reader over the generation state bytes. Any bounds,
    /// header, or UTF-8 violation throws WatchV1PublishException with the given
    /// fixed corrupt reason, so recovery never guesses.
    /// </summary>
    private sealed class StateReader
    {
        private readonly byte[] _bytes;
        private readonly string _corruptReason;
        private int _position;

        internal StateReader(byte[] bytes, string corruptReason)
        {
            _bytes = bytes;
            _corruptReason = corruptReason;
            _position = 0;
        }

        internal void Expect(byte[] header)
        {
            if (_bytes.Length < header.Length) throw new WatchV1PublishException(_corruptReason);
            for (int i = 0; i < header.Length; i++)
            {
                if (_bytes[i] != header[i]) throw new WatchV1PublishException(_corruptReason);
            }
            _position = header.Length;
        }

        internal int ReadInt32()
        {
            Require(4);
            int value = _bytes[_position] | (_bytes[_position + 1] << 8) |
                (_bytes[_position + 2] << 16) | (_bytes[_position + 3] << 24);
            _position += 4;
            return value;
        }

        internal long ReadInt64()
        {
            Require(8);
            long value = 0;
            for (int i = 7; i >= 0; i--) value = (value << 8) | _bytes[_position + i];
            _position += 8;
            return value;
        }

        internal string ReadString()
        {
            int length = ReadInt32();
            if (length < 0 || length > MaxStringLength) throw new WatchV1PublishException(_corruptReason);
            Require(length);
            string value;
            try { value = StrictUtf8.GetString(_bytes, _position, length); }
            catch (Exception) { throw new WatchV1PublishException(_corruptReason); }
            _position += length;
            return value;
        }

        internal byte[] ReadBytes(int length)
        {
            if (length < 0 || length > MaxStringLength) throw new WatchV1PublishException(_corruptReason);
            Require(length);
            byte[] value = new byte[length];
            Buffer.BlockCopy(_bytes, _position, value, 0, length);
            _position += length;
            return value;
        }

        internal void ExpectEnd()
        {
            if (_position != _bytes.Length) throw new WatchV1PublishException(_corruptReason);
        }

        private void Require(int count)
        {
            if (_position > _bytes.Length - count) throw new WatchV1PublishException(_corruptReason);
        }
    }
}
