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
using System.Security.Cryptography;
using System.Text;

public sealed class WatchV1PublishException : Exception
{
    public WatchV1PublishException(string message) : base(message) { }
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
        if (identity == null) throw new WatchV1PublishException("identity binding is required");
        ValidatePolicyId(policyId);
        if (effectiveRev < 0)
            throw new WatchV1PublishException("effectiveRev must not be negative");
        if (legacyPolicyRev < 0)
            throw new WatchV1PublishException("legacyPolicyRev must not be negative");
        ValidateLegacyPolicyHash(legacyPolicyHash);
        if (effectiveFlatJson == null)
            throw new WatchV1PublishException("effectiveFlatJson is required");

        Dictionary<string, object> fields = BuildModelFields(ParseFlatTokens(effectiveFlatJson));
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

    private static Dictionary<string, object> BuildModelFields(List<FlatToken> tokens)
    {
        Dictionary<string, object> fields = new Dictionary<string, object>(StringComparer.Ordinal);
        for (int i = 0; i < tokens.Count; i++)
        {
            FlatToken token = tokens[i];
            if (RevisionFieldNames.Contains(token.Key))
                throw new WatchV1PublishException(
                    "effective flat must not contain revision metadata: " + token.Key);
            if (ExcludedFieldNames.Contains(token.Key)) continue;
            if (StringFieldNames.Contains(token.Key)) { fields[token.Key] = StringValue(token); continue; }
            if (IntegerFieldNames.Contains(token.Key)) { fields[token.Key] = IntegerValue(token); continue; }
            if (DecimalFieldNames.Contains(token.Key)) { fields[token.Key] = DecimalValue(token); continue; }
            if (BoolFieldNames.Contains(token.Key)) { fields[token.Key] = BoolValue(token); continue; }
            throw new WatchV1PublishException("unknown effective flat field: " + token.Key);
        }
        RequireField(fields, StringFieldNames);
        RequireField(fields, IntegerFieldNames);
        RequireField(fields, DecimalFieldNames);
        RequireField(fields, BoolFieldNames);
        return fields;
    }

    private static void RequireField(Dictionary<string, object> fields, HashSet<string> declared)
    {
        foreach (string key in declared)
        {
            if (!fields.ContainsKey(key) && key != OptionalField)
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
