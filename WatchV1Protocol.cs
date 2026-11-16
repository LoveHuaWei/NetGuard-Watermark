using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

public sealed class WatchV1Tuple
{
    public WatchV1Tuple()
    {
        PolicyId = "";
        EffectiveHash = "";
    }

    public string PolicyId { get; set; }
    public long EffectiveRev { get; set; }
    public string EffectiveHash { get; set; }
}

public sealed class WatchV1Request
{
    private WatchV1Tuple _tuple = new WatchV1Tuple();

    public WatchV1Request()
    {
        Method = "GET";
        Path = "";
        WatchVersion = 1;
        DeviceId = "";
        Hostname = "";
        Username = "";
        TimeoutMs = 28000;
        ClientWatchId = "";
        RequestId = "";
        KeyId = "";
        Timestamp = "";
        Nonce = "";
        Body = new byte[0];
    }

    public string Method { get; set; }
    public string Path { get; set; }
    public int WatchVersion { get; set; }
    public string DeviceId { get; set; }
    public string Hostname { get; set; }
    public string Username { get; set; }
    public long SessionId { get; set; }
    public long LogonId { get; set; }
    public long IdentityGeneration { get; set; }
    public WatchV1Tuple Tuple
    {
        get { return _tuple; }
        set { _tuple = value; }
    }
    public string PolicyId { get { return _tuple.PolicyId; } set { _tuple.PolicyId = value; } }
    public long EffectiveRev { get { return _tuple.EffectiveRev; } set { _tuple.EffectiveRev = value; } }
    public string EffectiveHash { get { return _tuple.EffectiveHash; } set { _tuple.EffectiveHash = value; } }
    public int TimeoutMs { get; set; }
    public string ClientWatchId { get; set; }
    public string RequestId { get; set; }
    public long RequestSeq { get; set; }
    public string KeyId { get; set; }
    public string Timestamp { get; set; }
    public string Nonce { get; set; }
    public byte[] Body { get; set; }
}

public sealed class WatchV1Response
{
    private WatchV1Tuple _tuple = new WatchV1Tuple();

    public WatchV1Response()
    {
        Path = "";
        RequestId = "";
        Nonce = "";
        ClientWatchId = "";
        ServerTimeUtc = "";
        ErrorCode = "";
        Body = new byte[0];
    }

    public int Status { get; set; }
    public string Path { get; set; }
    public string RequestId { get; set; }
    public string Nonce { get; set; }
    public string ClientWatchId { get; set; }
    public long IdentityGeneration { get; set; }
    public string ServerTimeUtc { get; set; }
    public WatchV1Tuple Tuple
    {
        get { return _tuple; }
        set { _tuple = value; }
    }
    public string PolicyId { get { return _tuple.PolicyId; } set { _tuple.PolicyId = value; } }
    public long EffectiveRev { get { return _tuple.EffectiveRev; } set { _tuple.EffectiveRev = value; } }
    public string EffectiveHash { get { return _tuple.EffectiveHash; } set { _tuple.EffectiveHash = value; } }
    public string ErrorCode { get; set; }
    public long RetryAfterMs { get; set; }
    public byte[] Body { get; set; }
}

public sealed class WatchV1Policy
{
    private readonly IDictionary<string, object> _fields = new Dictionary<string, object>(StringComparer.Ordinal);

    public WatchV1Policy()
    {
        PolicyId = "";
    }

    public string PolicyId { get; set; }
    public IDictionary<string, object> Fields { get { return _fields; } }
}

public static class WatchV1Canonical
{
    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

    public static byte[] RequestBytes(WatchV1Request request)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (request.Tuple == null) throw new InvalidOperationException("request.Tuple is required");
        CanonicalWriter writer = new CanonicalWriter("NGREQ1\n");
        writer.Field("method", Nfc(request.Method));
        writer.Field("path", Nfc(request.Path));
        writer.Field("watchVersion", request.WatchVersion.ToString(CultureInfo.InvariantCulture));
        writer.Field("deviceId", Nfc(request.DeviceId));
        writer.Field("hostname", CaseFold(request.Hostname));
        writer.Field("username", CaseFold(request.Username));
        writer.Field("sessionId", request.SessionId.ToString(CultureInfo.InvariantCulture));
        writer.Field("logonId", request.LogonId.ToString(CultureInfo.InvariantCulture));
        writer.Field("identityGeneration", request.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
        writer.Field("policyId", Nfc(request.Tuple.PolicyId));
        writer.Field("effectiveRev", request.Tuple.EffectiveRev.ToString(CultureInfo.InvariantCulture));
        writer.Field("effectiveHash", Nfc(request.Tuple.EffectiveHash));
        int timeout = string.Equals(request.Path, "/api/policy/watch", StringComparison.Ordinal) ? request.TimeoutMs : 0;
        writer.Field("timeoutMs", timeout.ToString(CultureInfo.InvariantCulture));
        writer.Field("clientWatchId", Nfc(request.ClientWatchId));
        writer.Field("requestId", Nfc(request.RequestId));
        writer.Field("requestSeq", request.RequestSeq.ToString(CultureInfo.InvariantCulture));
        writer.Field("keyId", Nfc(request.KeyId));
        writer.Field("timestamp", Nfc(request.Timestamp));
        writer.Field("nonce", Nfc(request.Nonce));
        writer.Field("bodySha256", Sha256Hex(request.Body));
        return writer.Bytes();
    }

    public static byte[] ResponseBytes(WatchV1Response response)
    {
        if (response == null) throw new ArgumentNullException("response");
        if (response.Tuple == null) throw new InvalidOperationException("response.Tuple is required");
        CanonicalWriter writer = new CanonicalWriter("NGRSP1\n");
        writer.Field("status", response.Status.ToString("000", CultureInfo.InvariantCulture));
        writer.Field("path", Nfc(response.Path));
        writer.Field("requestId", Nfc(response.RequestId));
        writer.Field("nonce", Nfc(response.Nonce));
        writer.Field("clientWatchId", Nfc(response.ClientWatchId));
        writer.Field("identityGeneration", response.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
        writer.Field("serverTimeUtc", Nfc(response.ServerTimeUtc));
        writer.Field("policyId", Nfc(response.Tuple.PolicyId));
        writer.Field("effectiveRev", response.Tuple.EffectiveRev.ToString(CultureInfo.InvariantCulture));
        writer.Field("effectiveHash", Nfc(response.Tuple.EffectiveHash));
        writer.Field("errorCode", Nfc(response.ErrorCode));
        writer.Field("retryAfterMs", response.RetryAfterMs.ToString(CultureInfo.InvariantCulture));
        writer.Field("bodySha256", Sha256Hex(response.Body));
        return writer.Bytes();
    }

    public static byte[] PolicyBytes(WatchV1Policy policy)
    {
        if (policy == null) throw new ArgumentNullException("policy");
        Dictionary<string, object> normalized = new Dictionary<string, object>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, object> item in policy.Fields)
        {
            if (item.Key == null) throw new InvalidOperationException("policy key cannot be null");
            string key = Nfc(item.Key);
            if (key == "policyId") throw new InvalidOperationException("policyId is emitted separately");
            if (normalized.ContainsKey(key)) throw new InvalidOperationException("duplicate NFC policy key: " + key);
            normalized.Add(key, item.Value);
        }
        List<string> keys = new List<string>(normalized.Keys);
        keys.Sort(new Utf8StringComparer());

        CanonicalWriter writer = new CanonicalWriter("NGPOL1\n");
        for (int i = 0; i < keys.Count; i++)
        {
            string key = keys[i];
            string type;
            string value = PolicyValue(normalized[key], out type);
            writer.Field("key", key);
            writer.Field("type", type);
            writer.Field("value", value);
        }
        writer.Field("policyId", Nfc(policy.PolicyId));
        return writer.Bytes();
    }

    private static string PolicyValue(object input, out string type)
    {
        if (input == null)
        {
            type = "n";
            return "null";
        }
        if (input is string)
        {
            type = "s";
            return Nfc((string)input);
        }
        if (input is bool)
        {
            type = "b";
            return (bool)input ? "true" : "false";
        }
        type = "i";
        if (input is byte) return ((byte)input).ToString(CultureInfo.InvariantCulture);
        if (input is sbyte) return ((sbyte)input).ToString(CultureInfo.InvariantCulture);
        if (input is short) return ((short)input).ToString(CultureInfo.InvariantCulture);
        if (input is ushort) return ((ushort)input).ToString(CultureInfo.InvariantCulture);
        if (input is int) return ((int)input).ToString(CultureInfo.InvariantCulture);
        if (input is uint) return ((uint)input).ToString(CultureInfo.InvariantCulture);
        if (input is long) return ((long)input).ToString(CultureInfo.InvariantCulture);
        if (input is ulong)
        {
            ulong value = (ulong)input;
            if (value > long.MaxValue) throw new InvalidOperationException("policy integer exceeds Int64");
            return value.ToString(CultureInfo.InvariantCulture);
        }
        throw new InvalidOperationException("policy value must be a string, Boolean, Int64 integer, or null");
    }

    private static string Nfc(string value)
    {
        if (value == null) throw new InvalidOperationException("canonical string cannot be null");
        return value.Normalize(NormalizationForm.FormC);
    }

    private static string CaseFold(string value)
    {
        return Nfc(value).ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }

    private static string Sha256Hex(byte[] body)
    {
        byte[] actual = body ?? new byte[0];
        byte[] hash;
        using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(actual);
        StringBuilder text = new StringBuilder(hash.Length * 2);
        for (int i = 0; i < hash.Length; i++) text.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
        return text.ToString();
    }

    private sealed class Utf8StringComparer : IComparer<string>
    {
        public int Compare(string left, string right)
        {
            byte[] a = StrictUtf8.GetBytes(left);
            byte[] b = StrictUtf8.GetBytes(right);
            int count = Math.Min(a.Length, b.Length);
            for (int i = 0; i < count; i++)
            {
                if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
            }
            if (a.Length == b.Length) return 0;
            return a.Length < b.Length ? -1 : 1;
        }
    }

    private sealed class CanonicalWriter
    {
        private readonly MemoryStream _stream = new MemoryStream();

        internal CanonicalWriter(string domain)
        {
            Ascii(domain);
        }

        internal void Field(string name, string value)
        {
            byte[] bytes = StrictUtf8.GetBytes(Nfc(value));
            Ascii(name);
            Ascii("=");
            Ascii(bytes.Length.ToString(CultureInfo.InvariantCulture));
            Ascii(":");
            _stream.Write(bytes, 0, bytes.Length);
            _stream.WriteByte(10);
        }

        internal byte[] Bytes()
        {
            return _stream.ToArray();
        }

        private void Ascii(string value)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(value);
            _stream.Write(bytes, 0, bytes.Length);
        }
    }
}

public static class WatchV1Crypto
{
    public static string HmacBase64(byte[] secret, byte[] canonicalBytes)
    {
        if (secret == null) throw new ArgumentNullException("secret");
        if (canonicalBytes == null) throw new ArgumentNullException("canonicalBytes");
        using (HMACSHA256 hmac = new HMACSHA256(secret))
            return Convert.ToBase64String(hmac.ComputeHash(canonicalBytes));
    }

    public static bool FixedTimeEquals(byte[] left, byte[] right)
    {
        if (left == null || right == null) return false;
        int difference = left.Length ^ right.Length;
        int count = Math.Max(left.Length, right.Length);
        for (int i = 0; i < count; i++)
        {
            byte a = i < left.Length ? left[i] : (byte)0;
            byte b = i < right.Length ? right[i] : (byte)0;
            difference |= a ^ b;
        }
        return difference == 0;
    }
}

public static class WatchV1StrictJson
{
    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

    public static long Int64(string text)
    {
        if (text == null || text.Length == 0) throw new FormatException("Int64 value is empty");
        int firstDigit = text[0] == '-' ? 1 : 0;
        if (firstDigit == text.Length) throw new FormatException("Int64 sign has no digits");
        if (text[0] == '+') throw new FormatException("leading plus is not canonical");
        if (text[firstDigit] == '0' && text.Length - firstDigit > 1)
            throw new FormatException("leading zero is not canonical");
        for (int i = firstDigit; i < text.Length; i++)
            if (text[i] < '0' || text[i] > '9') throw new FormatException("Int64 value must contain decimal digits only");
        return long.Parse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
    }

    public static IDictionary<string, object> ParseObject(byte[] utf8, params string[] allowedFields)
    {
        if (utf8 == null) throw new ArgumentNullException("utf8");
        string json = StrictUtf8.GetString(utf8);
        JsonParser parser = new JsonParser(json, BuildAllowed(allowedFields));
        return parser.ParseDocument();
    }

    public static IDictionary<string, string> ParseQuery(string query, params string[] allowedFields)
    {
        if (query == null) throw new ArgumentNullException("query");
        HashSet<string> allowed = BuildAllowed(allowedFields);
        Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (query.Length == 0) return values;
        if (query[0] == '?') query = query.Substring(1);
        if (query.Length == 0) return values;
        string[] parts = query.Split(new char[] { '&' }, StringSplitOptions.None);
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length == 0) throw new FormatException("empty query field");
            int equals = parts[i].IndexOf('=');
            if (equals <= 0) throw new FormatException("query field requires a nonempty key and '='");
            string key = PercentDecode(parts[i].Substring(0, equals)).Normalize(NormalizationForm.FormC);
            if (allowed != null && !allowed.Contains(key)) throw new FormatException("unknown query field: " + key);
            if (values.ContainsKey(key)) throw new FormatException("duplicate query field: " + key);
            values.Add(key, PercentDecode(parts[i].Substring(equals + 1)));
        }
        return values;
    }

    private static HashSet<string> BuildAllowed(string[] allowedFields)
    {
        if (allowedFields == null) throw new ArgumentNullException("allowedFields");
        HashSet<string> allowed = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < allowedFields.Length; i++)
        {
            if (allowedFields[i] == null) throw new ArgumentNullException("allowedFields");
            allowed.Add(allowedFields[i].Normalize(NormalizationForm.FormC));
        }
        return allowed;
    }

    private static string PercentDecode(string value)
    {
        List<byte> decoded = new List<byte>(value.Length);
        int literalStart = 0;
        int position = 0;
        while (position < value.Length)
        {
            if (value[position] != '%')
            {
                position++;
                continue;
            }
            AppendUtf8(value, literalStart, position, decoded);
            if (position + 2 >= value.Length) throw new FormatException("incomplete percent escape");
            int high = Hex(value[position + 1]);
            int low = Hex(value[position + 2]);
            if (high < 0 || low < 0) throw new FormatException("invalid percent escape");
            decoded.Add((byte)((high << 4) | low));
            position += 3;
            literalStart = position;
        }
        AppendUtf8(value, literalStart, position, decoded);
        return StrictUtf8.GetString(decoded.ToArray());
    }

    private static void AppendUtf8(string value, int start, int end, List<byte> output)
    {
        if (end <= start) return;
        byte[] bytes = StrictUtf8.GetBytes(value.Substring(start, end - start));
        for (int i = 0; i < bytes.Length; i++) output.Add(bytes[i]);
    }

    private static int Hex(char value)
    {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    }

    private sealed class JsonParser
    {
        private readonly string _text;
        private readonly HashSet<string> _allowed;
        private int _position;

        internal JsonParser(string text, HashSet<string> allowed)
        {
            _text = text;
            _allowed = allowed;
        }

        internal IDictionary<string, object> ParseDocument()
        {
            Dictionary<string, object> values = new Dictionary<string, object>(StringComparer.Ordinal);
            SkipWhitespace();
            Expect('{');
            SkipWhitespace();
            if (Take('}'))
            {
                SkipWhitespace();
                RequireEnd();
                return values;
            }
            while (true)
            {
                SkipWhitespace();
                string key = ParseString().Normalize(NormalizationForm.FormC);
                if (_allowed != null && !_allowed.Contains(key)) throw new FormatException("unknown JSON field: " + key);
                if (values.ContainsKey(key)) throw new FormatException("duplicate JSON field: " + key);
                SkipWhitespace();
                Expect(':');
                SkipWhitespace();
                values.Add(key, ParseValue());
                SkipWhitespace();
                if (Take('}')) break;
                Expect(',');
            }
            SkipWhitespace();
            RequireEnd();
            return values;
        }

        private object ParseValue()
        {
            if (_position >= _text.Length) throw new FormatException("missing JSON value");
            char current = _text[_position];
            if (current == '"') return ParseString();
            if (current == '-' || (current >= '0' && current <= '9')) return ParseInteger();
            if (current == 't')
            {
                Literal("true");
                return true;
            }
            if (current == 'f')
            {
                Literal("false");
                return false;
            }
            if (current == 'n')
            {
                Literal("null");
                return null;
            }
            if (current == '{' || current == '[') throw new FormatException("nested JSON values are not supported by Watch v1");
            throw new FormatException("invalid JSON value");
        }

        private long ParseInteger()
        {
            int start = _position;
            if (_text[_position] == '-') _position++;
            int digits = _position;
            while (_position < _text.Length && _text[_position] >= '0' && _text[_position] <= '9') _position++;
            if (digits == _position) throw new FormatException("JSON number has no digits");
            return Int64(_text.Substring(start, _position - start));
        }

        private string ParseString()
        {
            Expect('"');
            StringBuilder value = new StringBuilder();
            while (_position < _text.Length)
            {
                char current = _text[_position++];
                if (current == '"') return value.ToString();
                if (current < 0x20) throw new FormatException("unescaped JSON control character");
                if (current == '\\')
                {
                    if (_position >= _text.Length) throw new FormatException("incomplete JSON escape");
                    char escape = _text[_position++];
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
                        case 'u': AppendUnicodeEscape(value); break;
                        default: throw new FormatException("invalid JSON escape");
                    }
                    continue;
                }
                if (char.IsHighSurrogate(current))
                {
                    if (_position >= _text.Length || !char.IsLowSurrogate(_text[_position]))
                        throw new FormatException("unpaired JSON high surrogate");
                    value.Append(current);
                    value.Append(_text[_position++]);
                    continue;
                }
                if (char.IsLowSurrogate(current)) throw new FormatException("unpaired JSON low surrogate");
                value.Append(current);
            }
            throw new FormatException("unterminated JSON string");
        }

        private void AppendUnicodeEscape(StringBuilder value)
        {
            char first = UnicodeEscapeChar();
            if (char.IsHighSurrogate(first))
            {
                if (_position + 1 >= _text.Length || _text[_position] != '\\' || _text[_position + 1] != 'u')
                    throw new FormatException("high surrogate requires a low surrogate escape");
                _position += 2;
                char second = UnicodeEscapeChar();
                if (!char.IsLowSurrogate(second)) throw new FormatException("invalid low surrogate escape");
                value.Append(first);
                value.Append(second);
                return;
            }
            if (char.IsLowSurrogate(first)) throw new FormatException("unpaired low surrogate escape");
            value.Append(first);
        }

        private char UnicodeEscapeChar()
        {
            if (_position + 4 > _text.Length) throw new FormatException("incomplete Unicode escape");
            int value = 0;
            for (int i = 0; i < 4; i++)
            {
                int digit = Hex(_text[_position++]);
                if (digit < 0) throw new FormatException("invalid Unicode escape");
                value = (value << 4) | digit;
            }
            return (char)value;
        }

        private void Literal(string expected)
        {
            if (_position + expected.Length > _text.Length || string.CompareOrdinal(_text, _position, expected, 0, expected.Length) != 0)
                throw new FormatException("invalid JSON literal");
            _position += expected.Length;
        }

        private void SkipWhitespace()
        {
            while (_position < _text.Length)
            {
                char current = _text[_position];
                if (current != ' ' && current != '\t' && current != '\r' && current != '\n') break;
                _position++;
            }
        }

        private bool Take(char expected)
        {
            if (_position < _text.Length && _text[_position] == expected)
            {
                _position++;
                return true;
            }
            return false;
        }

        private void Expect(char expected)
        {
            if (!Take(expected)) throw new FormatException("expected JSON character '" + expected + "'");
        }

        private void RequireEnd()
        {
            if (_position != _text.Length) throw new FormatException("trailing JSON content");
        }
    }
}

// ============================================================================
// Task 9: .NET 3.5 APM transport, request correlation, strict response
// validation, and trusted time recovery (client side).
//
//   WatchV1Timestamp       the strict YYYY-MM-DDTHH:mm:ss.sssZ wire format of
//                         spec 6.2 (the server keeps its own internal copy in
//                         WatermarkServer.WatchV1Store.cs; both implementations
//                         are the same civil-calendar algorithm).
//   IWatchV1UptimeClock /  the monotonic clock every deadline and sample
//   WatchV1UptimeClock     spacing is measured against (wall clock steps never
//                         move a deadline). The plan-level name
//                         IWatchV1MonotonicClock already exists in the
//                         server-only WatermarkServer.WatchV1Registry.cs and
//                         this shared file compiles into the server exe too,
//                         so the client interface carries its own name.
//   IWatchV1WallClock /   the injectable wall clock (only used to sign request
//   WatchV1UtcWallClock    timestamps and to measure trusted-time offsets).
//   WatchV1RandomIds      128-bit crypto-random lowercase hex identifiers.
//   WatchV1Correlation    the per-process request correlation: ONE
//                         clientWatchId per Service process, requestSeq
//                         advancing by one per HTTP attempt, and a FRESH
//                         requestId + nonce per attempt. Only a response whose
//                         requestId/nonce/clientWatchId/identityGeneration
//                         all match the CURRENT attempt can change any state;
//                         everything else is a stale drop.
//   WatchV1ResponseValidator  strict NGRSP1 response validation: signature
//                         (constant-time), the echoed correlation headers, the
//                         strict body schema, identity, tuple, the independent
//                         NGPOL1/SHA-256 recomputation from the flat (the
//                         explicit decimal field lineSpacing enters the model
//                         as an invariant "0.##" string, type s), and the
//                         KV/flat/top-level tuple equivalence. Over 4 MiB,
//                         unknown or duplicate fields, wrong Content-Type and
//                         invalid UTF-8 all fail. No signature header means
//                         UNSIGNED: an untrusted network failure that can
//                         never supply time, revision, identity or credential
//                         instructions.
//   WatchV1TimeRecovery   spec 11.3 trusted time: samples only from CURRENT,
//                         SIGNED 200/204/clock_skew responses, three samples
//                         at least 1 s apart within 15 s whose serverTime
//                         deltas track the monotonic deltas within 5 s, the
//                         MEDIAN offset adopted and persisted together with
//                         the last authenticated serverTime; a > 5 s rollback
//                         is rejected, alarmed and resampled, a repeated
//                         inconsistency stops time updates; identity or key
//                         rotation never resets the high-water.
//   WatchV1ApmTransport   the .NET 3.5 APM transport over the injectable wire:
//                         BeginGetRequestStream/BeginGetResponse/End/Abort with
//                         a total HTTP timeout of timeoutMs + 7000 ms enforced
//                         by a timer Abort (never a blocking GetResponse,
//                         WaitOne or Thread.Sleep driving the state machine).
//                         Each attempt owns exactly one terminal completion;
//                         Abort invalidates the local callback (the completion
//                         can never be current afterwards) and a late or
//                         duplicated wire callback is swallowed. The trusted
//                         time is fed ONLY from the current attempt's signed
//                         200/204/clock_skew completion.
//
// Compiled into WatermarkService.exe, WatermarkServer.exe and the Watch v1
// client test exe (.NET 3.5 / C# 3: no Task/async/await, no System.Text.Json,
// no HttpClient, no RegistryView, no post-3.5 APIs; System/System.Core only).
// The production HKLM time store lives in WatermarkService.WatchV1.cs; the
// tests use isolated fixtures and never write production HKLM.
// ============================================================================

/// <summary>
/// The strict wire timestamp format of spec 6.2: YYYY-MM-DDTHH:mm:ss.sssZ,
/// proleptic Gregorian, no leap seconds. ParseUnixMs throws FormatException on
/// anything the format does not cover; FormatUnixMs is its exact inverse.
/// </summary>
public static class WatchV1Timestamp
{
    public static long ParseUnixMs(string text)
    {
        if (text == null || text.Length != 24)
            throw new FormatException("Watch v1 timestamp must be YYYY-MM-DDTHH:mm:ss.sssZ");
        if (text[4] != '-' || text[7] != '-' || text[10] != 'T' || text[13] != ':'
            || text[16] != ':' || text[19] != '.' || text[23] != 'Z')
            throw new FormatException("Watch v1 timestamp separators are invalid");
        long year = Digits(text, 0, 4);
        long month = Digits(text, 5, 2);
        long day = Digits(text, 8, 2);
        long hour = Digits(text, 11, 2);
        long minute = Digits(text, 14, 2);
        long second = Digits(text, 17, 2);
        long millis = Digits(text, 20, 3);
        if (month < 1 || month > 12) throw new FormatException("Watch v1 timestamp month is invalid");
        if (day < 1 || day > DaysInMonth(year, month)) throw new FormatException("Watch v1 timestamp day is invalid");
        if (hour > 23 || minute > 59 || second > 59) throw new FormatException("Watch v1 timestamp time is invalid");
        return DaysFromCivil(year, month, day) * 86400000L
            + hour * 3600000L + minute * 60000L + second * 1000L + millis;
    }

    public static string FormatUnixMs(long unixMs)
    {
        long days = FloorDiv(unixMs, 86400000L);
        long remainder = unixMs - days * 86400000L;
        long year, month, day;
        CivilFromDays(days, out year, out month, out day);
        long hour = remainder / 3600000L;
        long minute = (remainder / 60000L) % 60L;
        long second = (remainder / 1000L) % 60L;
        long millis = remainder % 1000L;
        return string.Format(CultureInfo.InvariantCulture,
            "{0:0000}-{1:00}-{2:00}T{3:00}:{4:00}:{5:00}.{6:000}Z",
            year, month, day, hour, minute, second, millis);
    }

    private static long Digits(string text, int start, int count)
    {
        long value = 0;
        for (int i = start; i < start + count; i++)
        {
            char c = text[i];
            if (c < '0' || c > '9') throw new FormatException("Watch v1 timestamp contains a non-digit");
            value = value * 10 + (c - '0');
        }
        return value;
    }

    private static long FloorDiv(long value, long divisor)
    {
        long quotient = value / divisor;
        if ((value % divisor != 0) && ((value < 0) != (divisor < 0))) quotient--;
        return quotient;
    }

    private static long DaysInMonth(long year, long month)
    {
        if (month == 2) return IsLeapYear(year) ? 29 : 28;
        if (month == 4 || month == 6 || month == 9 || month == 11) return 30;
        return 31;
    }

    private static bool IsLeapYear(long year)
    {
        return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    }

    private static long DaysFromCivil(long year, long month, long day)
    {
        year -= month <= 2 ? 1 : 0;
        long era = (year >= 0 ? year : year - 399) / 400;
        long yearOfEra = year - era * 400;
        long dayOfYear = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
        long dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
        return era * 146097 + dayOfEra - 719468;
    }

    private static void CivilFromDays(long days, out long year, out long month, out long day)
    {
        days += 719468;
        long era = (days >= 0 ? days : days - 146096) / 146097;
        long dayOfEra = days - era * 146097;
        long yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
        year = yearOfEra + era * 400;
        long dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
        long monthPrime = (5 * dayOfYear + 2) / 153;
        day = dayOfYear - (153 * monthPrime + 2) / 5 + 1;
        month = monthPrime + (monthPrime < 10 ? 3 : -9);
        if (month <= 2) year++;
    }
}

/// <summary>
/// The monotonic clock every Watch deadline and trusted-time sample spacing is
/// measured against (spec 7.3): wall clock steps never move it.
/// </summary>
public interface IWatchV1UptimeClock
{
    long UptimeMs { get; }
}

/// <summary>
/// Production monotonic clock over the high-resolution performance counter
/// (QueryPerformanceCounter on Windows), which is immune to wall clock steps.
/// </summary>
public sealed class WatchV1UptimeClock : IWatchV1UptimeClock
{
    private readonly long _start = Stopwatch.GetTimestamp();

    public long UptimeMs
    {
        get { return (Stopwatch.GetTimestamp() - _start) * 1000L / Stopwatch.Frequency; }
    }
}

/// <summary>
/// The wall clock, only used to sign request timestamps and to measure the
/// trusted-time offset. Injectable so the tests can step it (including
/// backwards) while the monotonic clock keeps running.
/// </summary>
public interface IWatchV1WallClock
{
    long UtcNowUnixMs { get; }
}

public sealed class WatchV1UtcWallClock : IWatchV1WallClock
{
    public long UtcNowUnixMs
    {
        get { return (DateTime.UtcNow.Ticks - 621355968000000000L) / 10000L; }
    }
}

/// <summary>128-bit crypto-random identifiers in 32 lowercase hex chars.</summary>
public static class WatchV1RandomIds
{
    public static string NewHex32()
    {
        byte[] bytes = new byte[16];
        // No using: the .NET 3.5 RNGCryptoServiceProvider does not implement
        // IDisposable (ScreenVault.cs notes the same); the short-lived finalizable
        // instance matches the existing WatermarkServer.cs pattern.
        RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider();
        rng.GetBytes(bytes);
        StringBuilder text = new StringBuilder(32);
        for (int i = 0; i < bytes.Length; i++)
            text.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
        return text.ToString();
    }
}

/// <summary>
/// One HTTP attempt: the requestId/nonce pair freshly generated for it, the
/// process-wide clientWatchId and the per-process requestSeq allocated with
/// it, and the identityGeneration it was fenced with.
/// </summary>
public sealed class WatchV1Attempt
{
    public WatchV1Attempt(string id, string nonce, long requestSeq, string clientWatchId, long identityGeneration)
    {
        Id = id;
        Nonce = nonce;
        RequestSeq = requestSeq;
        ClientWatchId = clientWatchId;
        IdentityGeneration = identityGeneration;
    }

    public string Id { get; private set; }
    public string Nonce { get; private set; }
    public long RequestSeq { get; private set; }
    public string ClientWatchId { get; private set; }
    public long IdentityGeneration { get; private set; }
}

/// <summary>
/// The process-level Watch v1 identity (spec 5.1/8.1): ONE clientWatchId and ONE globally
/// increasing requestSeq shared by EVERY transport of the process - the supervisor's policy
/// channel and the independent heartbeat channel must never look like two processes, or the
/// server's single-device owner fencing would reject them against each other (fix round 1 I2).
/// requestId/nonce stay per-attempt. Each transport keeps its own in-flight state; only the
/// identity is shared. Thread-safe.
/// </summary>
public sealed class WatchV1ProcessIdentity
{
    private readonly object _gate = new object();
    private readonly string _clientWatchId;
    private long _requestSeq;

    public WatchV1ProcessIdentity()
    {
        _clientWatchId = WatchV1RandomIds.NewHex32();
    }

    /// <summary>A fixed identity (tests); the request sequence still starts at 1.</summary>
    public WatchV1ProcessIdentity(string clientWatchId)
    {
        if (string.IsNullOrEmpty(clientWatchId))
            throw new ArgumentException("clientWatchId is required", "clientWatchId");
        _clientWatchId = clientWatchId;
    }

    public string ClientWatchId { get { return _clientWatchId; } }

    /// <summary>The next globally unique, strictly increasing requestSeq of the process.</summary>
    public long NextRequestSeq()
    {
        lock (_gate)
        {
            _requestSeq = _requestSeq + 1;
            return _requestSeq;
        }
    }
}

/// <summary>
/// The per-process request correlation (spec 5.1): ONE clientWatchId per Service process and a
/// globally increasing requestSeq, and a FRESH requestId + nonce per attempt. IsCurrent is the
/// single authority deciding whether a response may change any state: only a response whose
/// requestId AND nonce match the CURRENT attempt is current - everything else (superseded
/// attempts) is a stale drop, whatever the status code. Thread-safe (completions arrive on wire
/// and timer threads).
/// </summary>
public sealed class WatchV1Correlation
{
    private readonly object _gate = new object();
    private readonly string _clientWatchId;
    private readonly WatchV1ProcessIdentity _process;   // null: a local sequence (one transport)
    private long _requestSeq;
    private WatchV1Attempt _current;

    public WatchV1Correlation(string clientWatchId)
        : this(clientWatchId, null)
    {
    }

    /// <summary>Fix round 1 (I2): share ONE process identity - the clientWatchId comes from it
    /// and every Begin draws the next GLOBAL requestSeq from it.</summary>
    public WatchV1Correlation(string clientWatchId, WatchV1ProcessIdentity process)
    {
        if (string.IsNullOrEmpty(clientWatchId))
            throw new ArgumentException("clientWatchId is required", "clientWatchId");
        _clientWatchId = clientWatchId;
        _process = process;
    }

    public string ClientWatchId { get { return _clientWatchId; } }

    /// <summary>The current attempt's requestId, or "" when no attempt exists.</summary>
    public string RequestId
    {
        get { lock (_gate) { return _current == null ? "" : _current.Id; } }
    }

    /// <summary>The current attempt's nonce, or "" when no attempt exists.</summary>
    public string Nonce
    {
        get { lock (_gate) { return _current == null ? "" : _current.Nonce; } }
    }

    /// <summary>The last allocated requestSeq (0 before the first attempt).</summary>
    public long RequestSeq
    {
        get { lock (_gate) { return _requestSeq; } }
    }

    /// <summary>
    /// Allocates the next attempt: a fresh requestId/nonce and the next requestSeq - the global
    /// process sequence when a process identity is shared, the local one otherwise. The previous
    /// attempt stops being current immediately; a response for it can only ever be a stale drop.
    /// </summary>
    public WatchV1Attempt Begin(long identityGeneration)
    {
        lock (_gate)
        {
            _requestSeq = _process != null ? _process.NextRequestSeq() : _requestSeq + 1;
            WatchV1Attempt attempt = new WatchV1Attempt(
                WatchV1RandomIds.NewHex32(), WatchV1RandomIds.NewHex32(),
                _requestSeq, _clientWatchId, identityGeneration);
            _current = attempt;
            return attempt;
        }
    }

    public bool IsCurrent(string requestId, string nonce)
    {
        if (requestId == null || nonce == null) return false;
        lock (_gate)
        {
            return _current != null
                && string.Equals(_current.Id, requestId, StringComparison.Ordinal)
                && string.Equals(_current.Nonce, nonce, StringComparison.Ordinal);
        }
    }
}

/// <summary>
/// One policy HTTP call the transport signs and sends: the endpoint (method,
/// path, absolute URL base), the normalized fenced identity, the applied tuple
/// (empty for identity-pending), the endpoint timeout (25000..30000 for the
/// watch, 0 for every other endpoint) and the POST body if any.
/// </summary>
public sealed class WatchV1TransportCall
{
    public WatchV1TransportCall()
    {
        Method = "GET";
        Path = "";
        UrlBase = "";
        DeviceId = "";
        Hostname = "";
        Username = "";
        AppliedTuple = new WatchV1Tuple();
        Body = new byte[0];
    }

    public string Method { get; set; }
    public string Path { get; set; }
    public string UrlBase { get; set; }
    public string DeviceId { get; set; }
    public string Hostname { get; set; }
    public string Username { get; set; }
    public long SessionId { get; set; }
    public long LogonId { get; set; }
    public long IdentityGeneration { get; set; }
    public WatchV1Tuple AppliedTuple { get; set; }
    public int TimeoutMs { get; set; }
    public byte[] Body { get; set; }
    /// <summary>
    /// Fix round 1 (C1/spec 6.1): the POST body factory - invoked AFTER the attempt ids are
    /// allocated, because the spec POST body carries ALL common fields (including the
    /// attempt-derived clientWatchId/requestId/requestSeq) in the JSON top level and the URL
    /// carries ONLY the base+path. The factory must be pure and deterministic; a throw
    /// propagates to the Begin caller before any wire request exists. GET calls never set it.
    /// </summary>
    public Func<WatchV1Attempt, byte[]> BodyFactory { get; set; }
}

public delegate void WatchV1TransportCallback(WatchV1AttemptCompletion completion);

/// <summary>
/// The terminal classification of one attempt. ValidResponse means the wire
/// response was signed, schema-valid and correlated (the status itself may be
/// 200, 204 or any signed error). InvalidResponse is a response that arrived
/// but failed validation (the signature, schema, body hash, correlation...).
/// Unsigned is a response without a signature header: per spec 6.4 it can only
/// be treated as an untrusted network failure and can never supply time,
/// revision, identity or credential instructions.
///
/// COMPLETION CONTRACT (Task 10 supervisor): Timeout and Aborted are terminals
/// the supervisor MUST handle (shared backoff, next attempt, shutdown
/// bookkeeping) REGARDLESS of IsCurrent - the total-timeout timer and an
/// explicit Abort mark the attempt aborted before its completion is delivered,
/// so a Timeout/Aborted completion legitimately carries IsCurrent == false
/// without being a stale drop. Only ValidResponse/InvalidResponse/Unsigned/
/// NetworkFailure completions with IsCurrent == false are stale drops (record
/// a metric, change nothing); a supervisor that drops every non-current
/// completion would stall on its own timeouts.
/// </summary>
public enum WatchV1CompletionKind
{
    ValidResponse = 0,
    InvalidResponse = 1,
    Unsigned = 2,
    NetworkFailure = 3,
    Timeout = 4,
    Aborted = 5
}

/// <summary>
/// A fully validated response. ServerTimeUtc/ServerTimeUnixMs are the SIGNED
/// server time of the response (only the transport decides whether it may feed
/// the trusted time). Tuple is the signed effective tuple (200: the new tuple,
/// 204: the unchanged tuple, errors: empty). The 200-only fields carry the
/// verified KV/flat projections, the recomputed effectiveHash and the
/// server-observed remote endpoint IP.
/// </summary>
public sealed class WatchV1ValidatedResponse
{
    public WatchV1ValidatedResponse()
    {
        ErrorCode = "";
        ServerTimeUtc = "";
        Tuple = new WatchV1Tuple();
        Kv = "";
        FlatJson = "";
        RemoteEndpointIp = "";
        RecomputedEffectiveHash = "";
    }

    public int Status { get; set; }
    public string ErrorCode { get; set; }
    public long RetryAfterMs { get; set; }
    public string ServerTimeUtc { get; set; }
    public long ServerTimeUnixMs { get; set; }
    public WatchV1Tuple Tuple { get; set; }
    public string Kv { get; set; }
    public string FlatJson { get; set; }
    public string RemoteEndpointIp { get; set; }
    public string RecomputedEffectiveHash { get; set; }
    /// <summary>
    /// Task 12 (spec 9.2): the OPTIONAL negotiated heartbeat interval carried by a signed 200
    /// (the full-snapshot 200 or the heartbeat ack); 0 = the field is absent (heartbeatV1Enabled
    /// is off). A present value is a typed long >= 1 - an illegal type or a non-positive value
    /// invalidates the WHOLE response (a protocol error; the caller keeps its last valid base).
    /// An out-of-range VALUE stays valid here: the CALLER clamps it to the protocol boundary
    /// (15000..120000) and records the signed configuration correction.
    /// </summary>
    public long HeartbeatIntervalMs { get; set; }
}

/// <summary>
/// The single terminal completion of one attempt. IsCurrent is evaluated at
/// delivery time: true only when the attempt was never aborted and is still
/// the correlation's current attempt. A completion with IsCurrent == false is a
/// stale drop: it can never change timers, owners, identity, fallback or time
/// state - the consumer records it and drops it. EXCEPTION: a Timeout or
/// Aborted completion is delivered with IsCurrent == false BECAUSE the
/// total-timeout timer / the explicit Abort marked the attempt aborted - the
/// supervisor must still handle those two kinds (see WatchV1CompletionKind);
/// only ValidResponse/InvalidResponse/Unsigned/NetworkFailure completions with
/// IsCurrent == false are stale drops.
/// </summary>
public sealed class WatchV1AttemptCompletion
{
    public WatchV1AttemptCompletion(bool isCurrent, WatchV1Attempt attempt, WatchV1CompletionKind kind,
        int status, string invalidReason, WatchV1ValidatedResponse response, Exception error)
    {
        IsCurrent = isCurrent;
        Attempt = attempt;
        Kind = kind;
        Status = status;
        InvalidReason = invalidReason;
        Response = response;
        Error = error;
    }

    public bool IsCurrent { get; private set; }
    public WatchV1Attempt Attempt { get; private set; }
    public WatchV1CompletionKind Kind { get; private set; }
    /// <summary>The wire status, or -1 when no response arrived.</summary>
    public int Status { get; private set; }
    /// <summary>The validation failure reason, set for InvalidResponse.</summary>
    public string InvalidReason { get; private set; }
    public WatchV1ValidatedResponse Response { get; private set; }
    public Exception Error { get; private set; }
}

/// <summary>
/// The persisted trusted-time record (spec 11.3): the last authenticated
/// serverTimeUtc and the adopted offset. Identity or key rotation NEVER resets
/// it. Codec NGTM1|&lt;serverTimeUnixMs&gt;|&lt;offsetMs&gt; - the offset may
/// be negative, the server time may not; Decode rejects anything Encode would
/// not have produced.
/// </summary>
public sealed class WatchV1TimeRecord
{
    public long ServerTimeUnixMs { get; set; }
    public long OffsetMs { get; set; }

    public static string Encode(WatchV1TimeRecord record)
    {
        if (record == null) throw new ArgumentNullException("record");
        if (record.ServerTimeUnixMs < 0)
            throw new InvalidOperationException("authenticated server time cannot be negative");
        return "NGTM1|"
            + record.ServerTimeUnixMs.ToString(CultureInfo.InvariantCulture)
            + "|" + record.OffsetMs.ToString(CultureInfo.InvariantCulture);
    }

    public static WatchV1TimeRecord Decode(string text)
    {
        if (text == null) return null;
        string[] parts = text.Split('|');
        if (parts.Length != 3) return null;
        if (parts[0] != "NGTM1") return null;
        long serverTime;
        if (!TryStrictDecimal(parts[1], out serverTime) || serverTime < 0) return null;
        long offset;
        if (!TryStrictDecimal(parts[2], out offset)) return null;
        WatchV1TimeRecord record = new WatchV1TimeRecord();
        record.ServerTimeUnixMs = serverTime;
        record.OffsetMs = offset;
        return record;
    }

    /// <summary>Canonical decimal digits with an optional single leading minus, no plus, no leading zero.</summary>
    private static bool TryStrictDecimal(string text, out long value)
    {
        value = 0;
        if (text == null || text.Length == 0 || text.Length > 20) return false;
        if (text[0] == '+') return false;
        int start = text[0] == '-' ? 1 : 0;
        if (start == text.Length) return false;
        for (int i = start; i < text.Length; i++)
            if (text[i] < '0' || text[i] > '9') return false;
        if (text[start] == '0' && text.Length - start > 1) return false;
        try
        {
            value = long.Parse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }
        catch (OverflowException)
        {
            return false;
        }
        return true;
    }
}

/// <summary>Durable persistence for the trusted-time high-water record.</summary>
public interface IWatchV1TimeStore
{
    /// <summary>The persisted record, or null when no baseline exists.</summary>
    WatchV1TimeRecord Load();

    /// <summary>ONE atomic single-value write of the record.</summary>
    void Save(WatchV1TimeRecord record);
}

/// <summary>The outcome of one trusted-time sample (spec 11.3).</summary>
public enum WatchV1SampleOutcome
{
    /// <summary>No series active: the sample passed the rollback check and advanced the high-water.</summary>
    SteadyAccepted = 0,
    /// <summary>A series is active but the sample came under 1 s after the previous one: skipped, the series keeps waiting.</summary>
    Skipped = 1,
    /// <summary>The sample joined the active series (not yet complete).</summary>
    Collected = 2,
    /// <summary>The third sample completed the series: the median offset was adopted and persisted.</summary>
    Adopted = 3,
    /// <summary>The sample would roll the authenticated time back more than 5 s: rejected, alarm raised, resampling triggered (or time updates stopped when already resampling).</summary>
    RejectedRollback = 4,
    /// <summary>The sample's serverTime delta disagrees with the monotonic delta by more than 5 s: the series failed.</summary>
    RejectedDrift = 5,
    /// <summary>The series could not complete within its 15 s window: failed.</summary>
    SeriesWindowMiss = 6,
    /// <summary>Time updates were stopped after a repeated inconsistency; the sample is ignored until ops remediates.</summary>
    Stopped = 7
}

/// <summary>
/// The spec 11.3 trusted-time recovery. Samples are fed by the transport ONLY
/// from current, signed 200/204/clock_skew completions - an unsigned 401/404,
/// an unknown-key response, a wrong-body-hash response and a late response can
/// never reach ObserveSample. A correction collects three samples at least 1 s
/// apart (monotonic) all within 15 s whose serverTime deltas track the
/// monotonic deltas within 5 s, then adopts the MEDIAN offset and persists the
/// last authenticated serverTime with it. Afterwards a sample that would roll
/// the authenticated time back more than 5 s is rejected and alarmed and
/// triggers resampling; a repeated inconsistency stops time updates entirely
/// until ops remediates (ResumeUpdates). The persisted record is loaded at
/// construction and is never reset by identity or key rotation.
/// </summary>
public sealed class WatchV1TimeRecovery
{
    public const long MinSampleSpacingMs = 1000;
    public const long MaxSeriesWindowMs = 15000;
    public const long MaxSampleDriftMs = 5000;
    public const long MaxRollbackMs = 5000;
    public const int RequiredSamples = 3;

    private readonly IWatchV1UptimeClock _uptime;
    private readonly IWatchV1TimeStore _store;
    private readonly object _gate = new object();
    private readonly List<TimeSample> _series = new List<TimeSample>(RequiredSamples);
    private long _offsetMs;
    private long _lastAuthenticatedMs;
    private bool _sampling;
    private bool _alarm;
    private bool _stopped;

    public WatchV1TimeRecovery(IWatchV1UptimeClock uptime, IWatchV1TimeStore store)
    {
        if (uptime == null) throw new ArgumentNullException("uptime");
        if (store == null) throw new ArgumentNullException("store");
        _uptime = uptime;
        _store = store;
        WatchV1TimeRecord record = store.Load();
        if (record != null)
        {
            _offsetMs = record.OffsetMs;
            _lastAuthenticatedMs = record.ServerTimeUnixMs;
        }
    }

    /// <summary>The adopted offset (persisted; 0 before the first adoption).</summary>
    public long OffsetMs { get { lock (_gate) { return _offsetMs; } } }

    /// <summary>The last authenticated serverTime high-water (never lowered).</summary>
    public long LastAuthenticatedServerTimeMs { get { lock (_gate) { return _lastAuthenticatedMs; } } }

    /// <summary>True while a three-sample series is collecting.</summary>
    public bool Sampling { get { lock (_gate) { return _sampling; } } }

    /// <summary>The samples collected by the active series (0 when none).</summary>
    public int PendingSampleCount { get { lock (_gate) { return _series.Count; } } }

    /// <summary>True after a rejected rollback: an operations alarm to raise.</summary>
    public bool AlarmRaised { get { lock (_gate) { return _alarm; } } }

    /// <summary>True after a repeated inconsistency: time updates are stopped until ops remediates.</summary>
    public bool TimeUpdatesStopped { get { lock (_gate) { return _stopped; } } }

    /// <summary>Starts (or restarts) a fresh three-sample series.</summary>
    public void BeginSampling()
    {
        lock (_gate)
        {
            if (_stopped) return;
            _series.Clear();
            _sampling = true;
        }
    }

    /// <summary>The ops remediation hook: clears the alarm and the stop, keeping the durable high-water.</summary>
    public void ResumeUpdates()
    {
        lock (_gate)
        {
            _stopped = false;
            _alarm = false;
            _sampling = false;
            _series.Clear();
        }
    }

    /// <summary>
    /// Feeds one trusted sample (serverTimeUnixMs of a signed current
    /// 200/204/clock_skew response, wallUnixMs read at the same moment).
    /// </summary>
    public WatchV1SampleOutcome ObserveSample(long serverTimeUnixMs, long wallUnixMs)
    {
        lock (_gate)
        {
            if (_stopped) return WatchV1SampleOutcome.Stopped;
            if (serverTimeUnixMs < _lastAuthenticatedMs - MaxRollbackMs)
            {
                // A > 5 s rollback: reject the sample, raise the alarm, and
                // resample; already resampling and still inconsistent -> stop
                // time updates entirely (ops remediation required).
                _alarm = true;
                _series.Clear();
                if (_sampling)
                {
                    _stopped = true;
                    _sampling = false;
                }
                else
                {
                    _sampling = true;
                }
                return WatchV1SampleOutcome.RejectedRollback;
            }
            if (!_sampling)
            {
                // Steady state: the offset only ever changes through a full
                // three-sample adoption; the high-water only moves forward.
                if (serverTimeUnixMs > _lastAuthenticatedMs)
                {
                    _lastAuthenticatedMs = serverTimeUnixMs;
                    Persist();
                }
                return WatchV1SampleOutcome.SteadyAccepted;
            }
            long uptimeMs = _uptime.UptimeMs;
            if (_series.Count > 0)
            {
                TimeSample first = _series[0];
                TimeSample last = _series[_series.Count - 1];
                if (uptimeMs - last.UptimeMs < MinSampleSpacingMs)
                    return WatchV1SampleOutcome.Skipped;
                if (uptimeMs - first.UptimeMs > MaxSeriesWindowMs)
                {
                    _series.Clear();
                    _sampling = false;
                    return WatchV1SampleOutcome.SeriesWindowMiss;
                }
                long drift = (serverTimeUnixMs - first.ServerTimeMs) - (uptimeMs - first.UptimeMs);
                if (drift > MaxSampleDriftMs || drift < -MaxSampleDriftMs)
                {
                    _series.Clear();
                    _sampling = false;
                    return WatchV1SampleOutcome.RejectedDrift;
                }
            }
            _series.Add(new TimeSample(serverTimeUnixMs, wallUnixMs, uptimeMs));
            if (_series.Count < RequiredSamples)
                return WatchV1SampleOutcome.Collected;
            long o1 = _series[0].ServerTimeMs - _series[0].WallMs;
            long o2 = _series[1].ServerTimeMs - _series[1].WallMs;
            long o3 = _series[2].ServerTimeMs - _series[2].WallMs;
            long median = Math.Max(Math.Min(o1, o2), Math.Min(o3, Math.Max(o1, o2)));
            _offsetMs = median;
            // The high-water only ever moves forward: an in-tolerance series
            // (all samples within the rollback tolerance of the current
            // high-water) can never LOWER the persisted authenticated time.
            _lastAuthenticatedMs = Math.Max(_lastAuthenticatedMs, _series[2].ServerTimeMs);
            _series.Clear();
            _sampling = false;
            Persist();
            return WatchV1SampleOutcome.Adopted;
        }
    }

    /// <summary>The trusted wall time for signing: wallUnixMs + the adopted offset.</summary>
    public long TrustedUnixMs(long wallUnixMs)
    {
        lock (_gate) { return wallUnixMs + _offsetMs; }
    }

    private void Persist()
    {
        WatchV1TimeRecord record = new WatchV1TimeRecord();
        record.ServerTimeUnixMs = _lastAuthenticatedMs;
        record.OffsetMs = _offsetMs;
        _store.Save(record);
    }

    private struct TimeSample
    {
        internal readonly long ServerTimeMs;
        internal readonly long WallMs;
        internal readonly long UptimeMs;

        internal TimeSample(long serverTimeMs, long wallMs, long uptimeMs)
        {
            ServerTimeMs = serverTimeMs;
            WallMs = wallMs;
            UptimeMs = uptimeMs;
        }
    }
}

/// <summary>
/// The raw HTTP request the transport drives, with APM semantics. The
/// production adapter wraps HttpWebRequest; the tests script it.
/// </summary>
public interface IWatchV1HttpRequest
{
    void SetHeader(string name, string value);
    void SetContentType(string value);
    void SetContentLength(long value);
    IAsyncResult BeginGetRequestStream(AsyncCallback callback, object state);
    Stream EndGetRequestStream(IAsyncResult result);
    IAsyncResult BeginGetResponse(AsyncCallback callback, object state);
    IWatchV1WebResponse EndGetResponse(IAsyncResult result);
    void Abort();
}

/// <summary>One wire response with a bounded body the transport reads.</summary>
public interface IWatchV1WebResponse : IDisposable
{
    int StatusCode { get; }
    string ContentType { get; }
    string Header(string name);
    Stream OpenBody();
}

/// <summary>Creates the raw requests of one transport.</summary>
public interface IWatchV1HttpWire
{
    /// <param name="totalTimeoutMs">The transport's total timeout (timeoutMs + 7000): bounds the sync body read/write too.</param>
    IWatchV1HttpRequest Create(string method, string url, long totalTimeoutMs);
}

/// <summary>
/// The production wire over HttpWebRequest (.NET 3.5 APM). ReadWriteTimeout is
/// set to the total timeout so the bounded synchronous body read inside the APM
/// callback cannot hang on a stalled server.
/// </summary>
public sealed class WatchV1HttpWebRequestWire : IWatchV1HttpWire
{
    public IWatchV1HttpRequest Create(string method, string url, long totalTimeoutMs)
    {
        HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
        request.Method = method;
        request.KeepAlive = false;
        if (totalTimeoutMs > 0 && totalTimeoutMs <= int.MaxValue)
            request.ReadWriteTimeout = (int)totalTimeoutMs;
        return new HttpWebRequestAdapter(request);
    }

    private sealed class HttpWebRequestAdapter : IWatchV1HttpRequest
    {
        private readonly HttpWebRequest _request;

        internal HttpWebRequestAdapter(HttpWebRequest request)
        {
            _request = request;
        }

        public void SetHeader(string name, string value) { _request.Headers[name] = value; }
        public void SetContentType(string value) { _request.ContentType = value; }
        public void SetContentLength(long value) { _request.ContentLength = value; }
        public IAsyncResult BeginGetRequestStream(AsyncCallback callback, object state)
        {
            return _request.BeginGetRequestStream(callback, state);
        }
        public Stream EndGetRequestStream(IAsyncResult result)
        {
            return _request.EndGetRequestStream(result);
        }
        public IAsyncResult BeginGetResponse(AsyncCallback callback, object state)
        {
            return _request.BeginGetResponse(callback, state);
        }
        public IWatchV1WebResponse EndGetResponse(IAsyncResult result)
        {
            return new HttpWebResponseAdapter((HttpWebResponse)_request.EndGetResponse(result));
        }
        public void Abort() { _request.Abort(); }
    }

    private sealed class HttpWebResponseAdapter : IWatchV1WebResponse
    {
        private readonly HttpWebResponse _response;

        internal HttpWebResponseAdapter(HttpWebResponse response)
        {
            _response = response;
        }

        public int StatusCode { get { return (int)_response.StatusCode; } }
        public string ContentType { get { return _response.ContentType; } }
        public string Header(string name) { return _response.Headers[name]; }
        public Stream OpenBody() { return _response.GetResponseStream(); }
        public void Dispose() { _response.Close(); }
    }
}

/// <summary>
/// The negotiated heartbeat interval protocol (spec 9.2, Task 12). heartbeatV1Enabled
/// defaults to OFF on the server: while off, the authenticated heartbeat answers the signed
/// 204 and the Watch 200 omits heartbeatIntervalMs, and clients keep the legacy
/// U[4500, 6000] ms period. While on, the full-snapshot 200 and the heartbeat ack carry the
/// negotiated base (default 60000 ms, allowed 15000..120000 ms); the client adopts it,
/// draws every round at I * U[0.9, 1.1], reports the adopted base, and an out-of-range signed
/// value is clamped to the boundary (a signed configuration correction); an illegal type or a
/// non-positive value is a protocol error and the client keeps its last valid base.
/// </summary>
public static class WatchV1HeartbeatNegotiation
{
    /// <summary>Spec 9.2: the negotiated base default.</summary>
    public const long DefaultIntervalMs = 60000;
    /// <summary>Spec 9.2: the negotiated base lower bound.</summary>
    public const long MinIntervalMs = 15000;
    /// <summary>Spec 9.2: the negotiated base upper bound.</summary>
    public const long MaxIntervalMs = 120000;
    /// <summary>Spec 9.2: every round is drawn at I * U[0.9, 1.1] (default 54..66 s).</summary>
    public const double RoundJitter = 0.1;

    /// <summary>
    /// Clamps a signed/configured interval into the protocol range (spec 9.2: 数值越界钳到边界).
    /// A non-positive value falls back to the 60000 ms default ("unset"), so a corrupt
    /// configuration can never disable the heartbeat window.
    /// </summary>
    public static long ClampIntervalMs(long intervalMs)
    {
        if (intervalMs <= 0) return DefaultIntervalMs;
        if (intervalMs < MinIntervalMs) return MinIntervalMs;
        if (intervalMs > MaxIntervalMs) return MaxIntervalMs;
        return intervalMs;
    }
}

/// <summary>
/// The strict NGRSP1 response validator (spec 6.3/7.1). Pure over the raw wire
/// data so the transport and the tests share one implementation: it verifies
/// the signature over the canonical response bytes, the echoed correlation
/// headers, the strict body schema, the identity, the tuple and the independent
/// NGPOL1/SHA-256 recomputation from the flat, and the KV/flat/top-level tuple
/// equivalence. TryValidate never throws.
/// </summary>
public sealed class WatchV1ResponseValidator
{
    /// <summary>Spec 6.1: the response body bound.</summary>
    public const int MaxResponseBytes = 4 * 1024 * 1024;

    /// <summary>Spec 6.1: the POST body bound.</summary>
    public const int MaxRequestBytes = 64 * 1024;

    // The flat model field tables - protocol constants shared with the server
    // projector (WatermarkServer.cs FlatStringFields/FlatNumberFields/
    // FlatBoolFields and WatermarkServer.PolicyV1.cs DecimalFields). The client
    // cannot reference the server lists (they live in server-only files), so
    // the tables are mirrored here; a change is a protocol change on both
    // runtimes.
    private static readonly string[] ModelStringFields = new string[]
    {
        "template", "dept", "timeFormat", "fontFamily", "colorRgb", "screenshotPolicy",
        "wmOutlineColorRgb", "badgeHoverAction", "badgeText", "badgeColorRgb", "badgeBgColorRgb",
        "shot_vault", "forensic_fetch", "shot_auto_sync"
    };
    private static readonly string[] ModelIntegerFields = new string[]
    {
        "opacity", "fontSize", "spacingX", "spacingY", "angle",
        "watermarkRefreshMs", "wmOutlineWidth", "wmOutlineAlpha",
        "badgeFontSize", "badgeMarginRight", "badgeMarginTop", "badgePosX", "badgePosY",
        "badgeBgAlpha", "badgeTextAlpha",
        "tileOffsetX", "tileOffsetY", "adaptiveStrength",
        "shot_vault_max_mb", "shot_vault_days"
    };
    // The only decimal-protocol field: it enters NGPOL1 as an invariant "0.##"
    // string (type s), never rounded or excluded (spec 5.2).
    private static readonly string[] ModelDecimalFields = new string[] { "lineSpacing" };
    private static readonly string[] ModelBoolFields = new string[]
    {
        "isBold", "antiCapture", "adaptiveColor", "watermarkEnabled", "wmOutline",
        "badgeEnabled", "badgeHideOnHover", "badgePerMonitor"
    };
    // The flat meta fields the server appends AFTER building the model from the
    // pre-meta flat: they never enter the model, but the effective* triple must
    // equal the signed tuple.
    private static readonly string[] FlatMetaFields = new string[]
    {
        "policyRev", "policyHash", "policyUpdatedAt",
        "effectivePolicyId", "effectiveRev", "effectiveHash"
    };
    // Keys that may appear alongside the business fields but never enter the
    // model (spec 5.2 exclusions, mirrored from the server projector).
    private static readonly string[] FlatExcludedFields = new string[]
    {
        "updatedAt", "Hits", "hits", "HitCount", "hitCount", "policyHits",
        "Hmac", "hmac", "LocalHmac", "localHmac",
        "DeviceId", "Hostname", "Ip", "Mac", "Username", "EmpId", "Department",
        "Os", "OsVersion", "AgentVersion", "ScreenshotPolicy", "Status", "TamperCount",
        "FirstSeen", "LastHeartbeat", "LastSeen", "Group", "LastHealthJson",
        "HealthUpdatedAt", "LastErrorAt", "ErrorCount24h", "ExpectedRev", "AppliedRev", "AppliedHash"
    };
    private static readonly string[] ChangedBodyFields = new string[]
    {
        "watchVersion", "requestId", "nonce", "clientWatchId", "requestSeq", "deviceId",
        "hostname", "username", "sessionId", "logonId", "identityGeneration",
        "remoteEndpointIp", "policyId", "effectiveRev", "effectiveHash",
        "kv", "flat", "serverTimeUtc", "heartbeatIntervalMs"
    };
    // Spec 6.1: /api/policy/version returns the VersionBody - the ChangedBody
    // field set WITHOUT the kv/flat projections (no snapshot content, so no
    // hash recomputation either); the signature, correlation, identity, tuple
    // and serverTime validation are unchanged.
    private static readonly string[] VersionBodyFields = new string[]
    {
        "watchVersion", "requestId", "nonce", "clientWatchId", "requestSeq", "deviceId",
        "hostname", "username", "sessionId", "logonId", "identityGeneration",
        "remoteEndpointIp", "policyId", "effectiveRev", "effectiveHash", "serverTimeUtc"
    };
    // Task 12 (spec 9.2): the heartbeatV1Enabled ack - a signed 200 carrying ONLY protocol
    // metadata (the VersionBody field set) plus the negotiated heartbeatIntervalMs; it never
    // carries business policy (no kv/flat, so no hash recomputation). The heartbeat path
    // keeps its OWN schema: the negotiated field rides the full-snapshot 200 and the ack,
    // never /api/policy/version.
    private static readonly string[] HeartbeatAckBodyFields = new string[]
    {
        "watchVersion", "requestId", "nonce", "clientWatchId", "requestSeq", "deviceId",
        "hostname", "username", "sessionId", "logonId", "identityGeneration",
        "remoteEndpointIp", "policyId", "effectiveRev", "effectiveHash", "serverTimeUtc",
        "heartbeatIntervalMs"
    };
    private static readonly string[] ErrorBodyFields = new string[]
    {
        "watchVersion", "requestId", "errorCode", "serverTimeUtc", "retryAfterMs"
    };
    // Spec 6.4: errorCode only takes the lowercase ASCII values of the error table.
    private static readonly string[] KnownErrorCodes = new string[]
    {
        "bad_request", "timeout_out_of_range", "clock_skew", "signature_invalid", "nonce_replay",
        "route_unavailable", "device_revoked", "identity_forbidden", "endpoint_forbidden",
        "stale_identity", "identity_conflict", "endpoint_rebind_required",
        "watch_replaced", "watch_owned", "stale_request", "too_large",
        "overloaded", "replacement_rate", "unavailable", "maintenance", "unknown_key"
    };
    private const string OptionalField = "badgeHoverAction";
    private const string SignatureHeader = "X-NetGuard-Signature";
    private const string RequestIdHeader = "X-NetGuard-Request-Id";
    private const string NonceHeader = "X-NetGuard-Nonce";
    private const string ClientWatchIdHeader = "X-NetGuard-Client-Watch-Id";
    private const string IdentityGenerationHeader = "X-NetGuard-Identity-Generation";
    private const string ServerTimeHeader = "X-NetGuard-Server-Time";
    private const string PolicyIdHeader = "X-NetGuard-Policy-Id";
    private const string EffectiveRevHeader = "X-NetGuard-Effective-Rev";
    private const string EffectiveHashHeader = "X-NetGuard-Effective-Hash";
    private const string RetryAfterHeader = "Retry-After";
    /// <summary>The fixed ASCII version path: its 200 is the VersionBody schema (no kv/flat).</summary>
    private const string VersionPath = "/api/policy/version";
    /// <summary>The fixed ASCII heartbeat path: its enabled 200 is the metadata-only ack schema (Task 12).</summary>
    private const string HeartbeatPath = "/api/clients/heartbeat";

    private static readonly HashSet<string> ModelStrings = BuildSet(ModelStringFields);
    private static readonly HashSet<string> ModelIntegers = BuildSet(ModelIntegerFields);
    private static readonly HashSet<string> ModelDecimals = BuildSet(ModelDecimalFields);
    private static readonly HashSet<string> ModelBools = BuildSet(ModelBoolFields);
    private static readonly HashSet<string> FlatMeta = BuildSet(FlatMetaFields);
    private static readonly HashSet<string> FlatExcluded = BuildSet(FlatExcludedFields);
    private static readonly HashSet<string> KnownErrors = BuildSet(KnownErrorCodes);

    private readonly byte[] _secret;

    public WatchV1ResponseValidator(string keyId, byte[] deviceSecret)
    {
        if (string.IsNullOrEmpty(keyId)) throw new ArgumentException("keyId is required", "keyId");
        if (deviceSecret == null) throw new ArgumentNullException("deviceSecret");
        _secret = (byte[])deviceSecret.Clone();
    }

    /// <summary>
    /// Validates one wire response for one attempt/call. Returns the validated
    /// response exactly when kind == ValidResponse; otherwise sets the failure
    /// kind (InvalidResponse or Unsigned) and the reason. Never throws.
    /// </summary>
    public WatchV1ValidatedResponse TryValidate(WatchV1Attempt attempt, WatchV1TransportCall call,
        int statusCode, string contentType, Func<string, string> header, byte[] body,
        out WatchV1CompletionKind kind, out string invalidReason)
    {
        kind = WatchV1CompletionKind.InvalidResponse;
        invalidReason = null;
        if (attempt == null) { invalidReason = "attempt"; return null; }
        if (call == null) { invalidReason = "call"; return null; }
        if (header == null) { invalidReason = "header"; return null; }
        if (body == null) body = new byte[0];
        if (body.Length > MaxResponseBytes) { invalidReason = "body_too_large"; return null; }
        if (body.Length > 0 && !IsJsonContentType(contentType)) { invalidReason = "content_type"; return null; }

        // No signature header: untrusted network failure (unknown-key 401 or an
        // old-server 404 may legally be unsigned). No time, no tuple, no body
        // parsing - the content is never trusted.
        string signature = header(SignatureHeader);
        if (signature == null || signature.Length == 0)
        {
            kind = WatchV1CompletionKind.Unsigned;
            return null;
        }

        string requestId = header(RequestIdHeader);
        string nonce = header(NonceHeader);
        string clientWatchId = header(ClientWatchIdHeader);
        string generationText = header(IdentityGenerationHeader);
        string serverTimeUtc = header(ServerTimeHeader);
        if (string.IsNullOrEmpty(requestId) || string.IsNullOrEmpty(nonce)
            || string.IsNullOrEmpty(clientWatchId) || string.IsNullOrEmpty(generationText)
            || string.IsNullOrEmpty(serverTimeUtc))
        {
            invalidReason = "echo_header";
            return null;
        }
        long generation;
        try { generation = WatchV1StrictJson.Int64(generationText); }
        catch (Exception) { invalidReason = "identity_generation_header"; return null; }
        long serverTimeMs;
        try { serverTimeMs = WatchV1Timestamp.ParseUnixMs(serverTimeUtc); }
        catch (Exception) { invalidReason = "server_time_header"; return null; }

        // The signed tuple comes from the echo headers; for error responses the
        // server signs the EMPTY tuple, so a tampered header fails the signature.
        string policyId = header(PolicyIdHeader);
        string revText = header(EffectiveRevHeader);
        string hashText = header(EffectiveHashHeader);
        long effectiveRev;
        try { effectiveRev = revText == null ? 0 : WatchV1StrictJson.Int64(revText); }
        catch (Exception) { invalidReason = "tuple_header"; return null; }
        if (policyId == null) policyId = "";
        if (hashText == null) hashText = "";

        bool changed = statusCode == 200;
        bool unchanged = statusCode == 204;
        string errorCode = "";
        long retryAfterMs = 0;
        if (!changed && !unchanged)
        {
            // Compact signed error body (spec 6.3): at least watchVersion,
            // requestId, errorCode, serverTimeUtc, retryAfterMs.
            IDictionary<string, object> error;
            if (!TryParseBody(body, ErrorBodyFields, out error, ref invalidReason)) return null;
            if (!CheckErrorBody(error, attempt, serverTimeUtc, out errorCode, out retryAfterMs, ref invalidReason))
                return null;
            string retryAfterHeader = header(RetryAfterHeader);
            if (retryAfterHeader != null)
            {
                long retrySeconds;
                if (!TryStrictInteger(retryAfterHeader, out retrySeconds)
                    || retrySeconds < 0
                    || retrySeconds * 1000L != retryAfterMs)
                {
                    invalidReason = "retry_after_header";
                    return null;
                }
            }
        }

        // The NGRSP1 signature over the canonical response bytes, constant-time.
        WatchV1Response canonical = new WatchV1Response();
        canonical.Status = statusCode;
        canonical.Path = call.Path;
        canonical.RequestId = requestId;
        canonical.Nonce = nonce;
        canonical.ClientWatchId = clientWatchId;
        canonical.IdentityGeneration = generation;
        canonical.ServerTimeUtc = serverTimeUtc;
        canonical.Tuple.PolicyId = policyId;
        canonical.Tuple.EffectiveRev = effectiveRev;
        canonical.Tuple.EffectiveHash = hashText;
        canonical.ErrorCode = errorCode;
        canonical.RetryAfterMs = retryAfterMs;
        canonical.Body = body;
        byte[] expected;
        try { expected = Convert.FromBase64String(signature); }
        catch (Exception) { invalidReason = "signature_encoding"; return null; }
        byte[] actual = Convert.FromBase64String(
            WatchV1Crypto.HmacBase64(_secret, WatchV1Canonical.ResponseBytes(canonical)));
        if (!WatchV1Crypto.FixedTimeEquals(expected, actual)) { invalidReason = "signature"; return null; }

        // Correlation (spec 6.4): the response must correlate with the attempt
        // it completes - requestId, nonce, clientWatchId and identityGeneration.
        if (!string.Equals(requestId, attempt.Id, StringComparison.Ordinal)
            || !string.Equals(nonce, attempt.Nonce, StringComparison.Ordinal)
            || !string.Equals(clientWatchId, attempt.ClientWatchId, StringComparison.Ordinal)
            || generation != attempt.IdentityGeneration)
        {
            invalidReason = "correlation";
            return null;
        }

        WatchV1ValidatedResponse validated = new WatchV1ValidatedResponse();
        validated.Status = statusCode;
        validated.ErrorCode = errorCode;
        validated.RetryAfterMs = retryAfterMs;
        validated.ServerTimeUtc = serverTimeUtc;
        validated.ServerTimeUnixMs = serverTimeMs;
        validated.Tuple.PolicyId = policyId;
        validated.Tuple.EffectiveRev = effectiveRev;
        validated.Tuple.EffectiveHash = hashText;

        if (changed)
        {
            if (policyId.Length == 0 || !IsSha256Hash(hashText) || effectiveRev < 1)
            {
                invalidReason = "tuple_200";
                return null;
            }
            string remoteEndpointIp;
            if (string.Equals(call.Path, VersionPath, StringComparison.Ordinal))
            {
                // Spec 6.1: /api/policy/version returns the VersionBody (no
                // kv/flat projections) - every check above (signature, echo
                // headers, schema, correlation, identity, tuple, serverTime)
                // applies unchanged, but there is no snapshot content and so
                // no hash recomputation. The negotiated heartbeatIntervalMs
                // never rides the version schema (Task 12: the field rides
                // the full-snapshot 200 and the heartbeat ack only).
                IDictionary<string, object> values;
                if (!TryParseBody(body, VersionBodyFields, out values, ref invalidReason)) return null;
                if (!CheckTupleBody(values, attempt, call, policyId, effectiveRev, hashText,
                        serverTimeUtc, ref invalidReason, out remoteEndpointIp))
                    return null;
                validated.RemoteEndpointIp = remoteEndpointIp;
            }
            else if (string.Equals(call.Path, HeartbeatPath, StringComparison.Ordinal))
            {
                // Task 12 (spec 9.2): the heartbeatV1Enabled ack - the metadata-only 200 (the
                // VersionBody checks plus the optional negotiated heartbeatIntervalMs); no
                // kv/flat, no hash recomputation, never business policy.
                IDictionary<string, object> values;
                if (!TryParseBody(body, HeartbeatAckBodyFields, out values, ref invalidReason)) return null;
                if (!CheckTupleBody(values, attempt, call, policyId, effectiveRev, hashText,
                        serverTimeUtc, ref invalidReason, out remoteEndpointIp))
                    return null;
                long intervalMs;
                if (!TryOptionalHeartbeatInterval(values, ref invalidReason, out intervalMs)) return null;
                validated.RemoteEndpointIp = remoteEndpointIp;
                validated.HeartbeatIntervalMs = intervalMs;
            }
            else
            {
                // The full-snapshot endpoints (watch / full-policy / rebind)
                // return the complete kv + flat projections of one canonical
                // model; the client recomputes NGPOL1/SHA-256 from the flat
                // independently and proves the KV/flat/top-level equivalence.
                // The optional negotiated heartbeatIntervalMs may ride the 200
                // while the server switch is on (Task 12).
                IDictionary<string, object> values;
                if (!TryParseBody(body, ChangedBodyFields, out values, ref invalidReason)) return null;
                if (!CheckTupleBody(values, attempt, call, policyId, effectiveRev, hashText,
                        serverTimeUtc, ref invalidReason, out remoteEndpointIp))
                    return null;
                long intervalMs;
                if (!TryOptionalHeartbeatInterval(values, ref invalidReason, out intervalMs)) return null;
                validated.HeartbeatIntervalMs = intervalMs;
                string kv;
                string flat;
                kv = RequireString(values, "kv", ref invalidReason);
                if (kv == null || kv.Length == 0) { invalidReason = "kv_body"; return null; }
                flat = RequireString(values, "flat", ref invalidReason);
                if (flat == null || flat.Length == 0) { invalidReason = "flat_body"; return null; }

                // Independent NGPOL1/SHA-256 recomputation from the flat model
                // (never trust the server hash): the explicit decimal field
                // lineSpacing enters the model as an invariant "0.##" string.
                WatchV1Policy model;
                string flatPolicyId;
                long flatRev;
                string flatHash;
                if (!TryBuildModelFromFlat(flat, policyId, out model,
                        out flatPolicyId, out flatRev, out flatHash, ref invalidReason))
                    return null;
                string recomputed = "sha256:" + Sha256Hex(WatchV1Canonical.PolicyBytes(model));
                if (!string.Equals(recomputed, hashText, StringComparison.Ordinal))
                {
                    invalidReason = "effective_hash";
                    return null;
                }
                // The flat projection must carry the same tuple (top-level == flat == KV).
                if (!string.Equals(flatPolicyId, policyId, StringComparison.Ordinal)
                    || flatRev != effectiveRev
                    || !string.Equals(flatHash, hashText, StringComparison.Ordinal))
                {
                    invalidReason = "flat_tuple";
                    return null;
                }
                string kvPolicyId;
                long kvRev;
                string kvHash;
                if (!TryKvTuple(kv, out kvPolicyId, out kvRev, out kvHash))
                {
                    invalidReason = "kv_tuple";
                    return null;
                }
                if (!string.Equals(kvPolicyId, policyId, StringComparison.Ordinal)
                    || kvRev != effectiveRev
                    || !string.Equals(kvHash, hashText, StringComparison.Ordinal))
                {
                    invalidReason = "kv_tuple";
                    return null;
                }
                validated.Kv = kv;
                validated.FlatJson = flat;
                validated.RemoteEndpointIp = remoteEndpointIp;
                validated.RecomputedEffectiveHash = recomputed;
            }
        }
        else if (unchanged)
        {
            // 204: only a well-formed CURRENT tuple may come back. For /api/policy/watch the
            // tuple must additionally be EXACTLY the requested (applied) tuple - never a
            // pending empty tuple (spec 7.2). For /api/clients/heartbeat the signed 204 is an
            // ACK (Task 12 fix round 2/Task 14): a pending device (its report carries the empty
            // applied tuple) or a device whose applied tuple lags the current tuple must still
            // verify against the CURRENT tuple the server answers - the applied-tuple equality
            // rule is watch-path-only and must never force a protocol error or a 30 s beat
            // cadence on a converging device.
            WatchV1Tuple applied = call.AppliedTuple ?? new WatchV1Tuple();
            bool heartbeatAck = string.Equals(call.Path, HeartbeatPath, StringComparison.Ordinal);
            if (policyId.Length == 0 || !IsSha256Hash(hashText) || effectiveRev < 1)
            {
                invalidReason = "tuple_204";
                return null;
            }
            if (!heartbeatAck
                && (!string.Equals(policyId, applied.PolicyId, StringComparison.Ordinal)
                    || effectiveRev != applied.EffectiveRev
                    || !string.Equals(hashText, applied.EffectiveHash, StringComparison.Ordinal)))
            {
                invalidReason = "tuple_204";
                return null;
            }
        }
        // Error responses sign the EMPTY tuple: the signature above already
        // proved the canonical tuple, and the body cross-checks passed.

        kind = WatchV1CompletionKind.ValidResponse;
        return validated;
    }

    private static bool CheckErrorBody(IDictionary<string, object> values, WatchV1Attempt attempt,
        string serverTimeUtc, out string errorCode, out long retryAfterMs, ref string invalidReason)
    {
        errorCode = "";
        retryAfterMs = 0;
        if (!RequireInteger(values, "watchVersion", 1L, ref invalidReason)) return false;
        string bodyRequestId = RequireString(values, "requestId", ref invalidReason);
        if (bodyRequestId == null) return false;
        if (!string.Equals(bodyRequestId, attempt.Id, StringComparison.Ordinal))
        {
            invalidReason = "request_id_body";
            return false;
        }
        string bodyServerTime = RequireString(values, "serverTimeUtc", ref invalidReason);
        if (bodyServerTime == null) return false;
        if (!string.Equals(bodyServerTime, serverTimeUtc, StringComparison.Ordinal))
        {
            invalidReason = "server_time_body";
            return false;
        }
        errorCode = RequireString(values, "errorCode", ref invalidReason);
        if (errorCode == null) return false;
        if (errorCode.Length == 0 || !KnownErrors.Contains(errorCode))
        {
            invalidReason = "error_code";
            return false;
        }
        object boxed;
        if (!values.TryGetValue("retryAfterMs", out boxed) || !(boxed is long))
        {
            invalidReason = "retry_after_body";
            return false;
        }
        retryAfterMs = (long)boxed;
        if (retryAfterMs < 0)
        {
            invalidReason = "retry_after_body";
            return false;
        }
        return true;
    }

    /// <summary>
    /// The 200 body checks shared by the version and full-snapshot schemas:
    /// watchVersion, the echoed correlation, the identity, the top-level tuple
    /// (== the signed header tuple) and serverTimeUtc. The full-snapshot
    /// endpoints additionally read kv/flat at the call site.
    /// </summary>
    private static bool CheckTupleBody(IDictionary<string, object> values, WatchV1Attempt attempt,
        WatchV1TransportCall call, string policyId, long effectiveRev, string hashText,
        string serverTimeUtc, ref string invalidReason, out string remoteEndpointIp)
    {
        remoteEndpointIp = "";
        if (!RequireInteger(values, "watchVersion", 1L, ref invalidReason)) return false;
        if (!MatchString(values, "requestId", attempt.Id, ref invalidReason)) return false;
        if (!MatchString(values, "nonce", attempt.Nonce, ref invalidReason)) return false;
        if (!MatchString(values, "clientWatchId", attempt.ClientWatchId, ref invalidReason)) return false;
        object boxedSeq;
        if (!values.TryGetValue("requestSeq", out boxedSeq) || !(boxedSeq is long) || (long)boxedSeq != attempt.RequestSeq)
        {
            invalidReason = "request_seq_body";
            return false;
        }
        if (!MatchString(values, "deviceId", call.DeviceId, ref invalidReason)) return false;
        if (!MatchFolded(values, "hostname", call.Hostname, ref invalidReason)) return false;
        if (!MatchFolded(values, "username", call.Username, ref invalidReason)) return false;
        object boxedSession;
        if (!values.TryGetValue("sessionId", out boxedSession) || !(boxedSession is long)
            || (long)boxedSession != call.SessionId)
        {
            invalidReason = "session_body";
            return false;
        }
        object boxedLogon;
        if (!values.TryGetValue("logonId", out boxedLogon) || !(boxedLogon is long)
            || (long)boxedLogon != call.LogonId)
        {
            invalidReason = "logon_body";
            return false;
        }
        object boxedGeneration;
        if (!values.TryGetValue("identityGeneration", out boxedGeneration) || !(boxedGeneration is long)
            || (long)boxedGeneration != attempt.IdentityGeneration)
        {
            invalidReason = "identity_generation_body";
            return false;
        }
        remoteEndpointIp = RequireString(values, "remoteEndpointIp", ref invalidReason);
        if (remoteEndpointIp == null) return false;
        if (remoteEndpointIp.Length == 0 || remoteEndpointIp.Length > 45)
        {
            invalidReason = "remote_endpoint_body";
            return false;
        }
        for (int i = 0; i < remoteEndpointIp.Length; i++)
            if (remoteEndpointIp[i] < 0x21 || remoteEndpointIp[i] > 0x7E)
            {
                invalidReason = "remote_endpoint_body";
                return false;
            }
        if (!MatchString(values, "policyId", policyId, ref invalidReason)) return false;
        object boxedRev;
        if (!values.TryGetValue("effectiveRev", out boxedRev) || !(boxedRev is long) || (long)boxedRev != effectiveRev)
        {
            invalidReason = "effective_rev_body";
            return false;
        }
        if (!MatchString(values, "effectiveHash", hashText, ref invalidReason)) return false;
        if (!MatchString(values, "serverTimeUtc", serverTimeUtc, ref invalidReason)) return false;
        return true;
    }

    /// <summary>
    /// Task 12 (spec 9.2): the optional negotiated heartbeatIntervalMs. An ABSENT field is legal
    /// (heartbeatV1Enabled is off, or a later response keeps the last negotiated base); a PRESENT
    /// field must be a typed long >= 1 - an illegal type (a string, a bool, a float) or a
    /// non-positive value is a PROTOCOL ERROR that invalidates the whole response, so the caller
    /// keeps its last valid base and records the error. A present out-of-range VALUE stays valid:
    /// the caller clamps it to the 15000..120000 protocol boundary and records the signed
    /// configuration correction.
    /// </summary>
    private static bool TryOptionalHeartbeatInterval(IDictionary<string, object> values,
        ref string invalidReason, out long intervalMs)
    {
        intervalMs = 0;
        object boxed;
        if (!values.TryGetValue("heartbeatIntervalMs", out boxed)) return true;
        if (!(boxed is long) || (long)boxed < 1L)
        {
            invalidReason = "heartbeat_interval_body";
            return false;
        }
        intervalMs = (long)boxed;
        return true;
    }

    /// <summary>
    /// Rebuilds the NGPOL1 model from the flat JSON projection exactly the way
    /// the server projector built it: skip the appended meta fields and the
    /// spec 5.2 exclusions, classify every business field by the shared field
    /// tables (an empty string projects to null; the decimal lineSpacing
    /// formats as an invariant "0.##" string), require every declared field
    /// except the optional badgeHoverAction, and reject anything else. Also
    /// extracts the flat's effective* tuple for the equivalence check.
    /// </summary>
    private static bool TryBuildModelFromFlat(string flat, string policyId, out WatchV1Policy model,
        out string flatPolicyId, out long flatRev, out string flatHash, ref string invalidReason)
    {
        model = null;
        flatPolicyId = null;
        flatRev = 0;
        flatHash = null;
        List<FlatField> fields;
        try { fields = WatchV1FlatJson.Parse(flat); }
        catch (Exception) { invalidReason = "flat_json"; return false; }
        Dictionary<string, object> modelFields = new Dictionary<string, object>(64, StringComparer.Ordinal);
        bool policyRevSeen = false;
        bool policyHashSeen = false;
        for (int i = 0; i < fields.Count; i++)
        {
            FlatField field = fields[i];
            string key = field.Key;
            if (FlatMeta.Contains(key))
            {
                if (key == "effectivePolicyId")
                {
                    if (field.Kind != FlatFieldKind.String) { invalidReason = "flat_meta"; return false; }
                    flatPolicyId = field.Text;
                }
                else if (key == "effectiveRev")
                {
                    long rev;
                    if (field.Kind != FlatFieldKind.Number
                        || !TryStrictInteger(field.Text, out rev))
                    {
                        invalidReason = "flat_meta";
                        return false;
                    }
                    flatRev = rev;
                }
                else if (key == "effectiveHash")
                {
                    if (field.Kind != FlatFieldKind.String) { invalidReason = "flat_meta"; return false; }
                    flatHash = field.Text;
                }
                else if (key == "policyRev") policyRevSeen = true;
                else if (key == "policyHash") policyHashSeen = true;
                continue;
            }
            if (FlatExcluded.Contains(key)) continue;
            if (ModelStrings.Contains(key))
            {
                if (field.Kind == FlatFieldKind.Null) { modelFields[key] = null; continue; }
                if (field.Kind == FlatFieldKind.String)
                {
                    modelFields[key] = field.Text.Length == 0 ? null : field.Text;
                    continue;
                }
                invalidReason = "flat_field_type";
                return false;
            }
            if (ModelIntegers.Contains(key))
            {
                long value;
                if (field.Kind != FlatFieldKind.Number || field.Text.IndexOf('.') >= 0
                    || !TryStrictInteger(field.Text, out value))
                {
                    invalidReason = "flat_field_type";
                    return false;
                }
                modelFields[key] = value;
                continue;
            }
            if (ModelDecimals.Contains(key))
            {
                if (field.Kind != FlatFieldKind.Number) { invalidReason = "flat_field_type"; return false; }
                double value;
                if (!double.TryParse(field.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out value)
                    || double.IsNaN(value) || double.IsInfinity(value))
                {
                    invalidReason = "flat_field_value";
                    return false;
                }
                modelFields[key] = value.ToString("0.##", CultureInfo.InvariantCulture);
                continue;
            }
            if (ModelBools.Contains(key))
            {
                if (field.Kind == FlatFieldKind.True) { modelFields[key] = true; continue; }
                if (field.Kind == FlatFieldKind.False) { modelFields[key] = false; continue; }
                invalidReason = "flat_field_type";
                return false;
            }
            // The server projector rejects unknown fields, and the snake_case
            // revision fields can never appear in a server-produced flat either.
            invalidReason = "flat_field_unknown";
            return false;
        }
        if (flatPolicyId == null || flatHash == null || !policyRevSeen || !policyHashSeen)
        {
            invalidReason = "flat_meta";
            return false;
        }
        // Every declared business field is required except the optional badgeHoverAction.
        for (int i = 0; i < ModelStringFields.Length; i++)
            if (!modelFields.ContainsKey(ModelStringFields[i]) && ModelStringFields[i] != OptionalField)
            {
                invalidReason = "flat_field_missing";
                return false;
            }
        for (int i = 0; i < ModelIntegerFields.Length; i++)
            if (!modelFields.ContainsKey(ModelIntegerFields[i]))
            {
                invalidReason = "flat_field_missing";
                return false;
            }
        for (int i = 0; i < ModelDecimalFields.Length; i++)
            if (!modelFields.ContainsKey(ModelDecimalFields[i]))
            {
                invalidReason = "flat_field_missing";
                return false;
            }
        for (int i = 0; i < ModelBoolFields.Length; i++)
            if (!modelFields.ContainsKey(ModelBoolFields[i]))
            {
                invalidReason = "flat_field_missing";
                return false;
            }
        WatchV1Policy built = new WatchV1Policy();
        built.PolicyId = policyId;
        foreach (KeyValuePair<string, object> entry in modelFields) built.Fields[entry.Key] = entry.Value;
        model = built;
        return true;
    }

    /// <summary>The effective_* tail lines of the KV projection (top-level == KV equivalence).</summary>
    private static bool TryKvTuple(string kv, out string policyId, out long rev, out string hash)
    {
        policyId = null;
        rev = 0;
        hash = null;
        string[] lines = kv.Replace("\r\n", "\n").Split('\n');
        bool policySeen = false;
        bool revSeen = false;
        bool hashSeen = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)
                || line.StartsWith(";", StringComparison.Ordinal))
                continue;
            int equals = line.IndexOf('=');
            if (equals <= 0) continue;
            string key = line.Substring(0, equals).Trim();
            string value = line.Substring(equals + 1).Trim();
            if (key == "effective_policy_id" && !policySeen) { policyId = value; policySeen = true; }
            else if (key == "effective_rev" && !revSeen)
            {
                long parsed;
                if (!TryStrictInteger(value, out parsed)) return false;
                rev = parsed;
                revSeen = true;
            }
            else if (key == "effective_hash" && !hashSeen) { hash = value; hashSeen = true; }
        }
        return policySeen && revSeen && hashSeen;
    }

    private static bool TryParseBody(byte[] body, string[] allowedFields,
        out IDictionary<string, object> values, ref string invalidReason)
    {
        values = null;
        if (body == null || body.Length == 0)
        {
            invalidReason = "body_missing";
            return false;
        }
        try
        {
            values = WatchV1StrictJson.ParseObject(body, allowedFields);
            return true;
        }
        catch (Exception)
        {
            invalidReason = "body_schema";
            return false;
        }
    }

    private static bool RequireInteger(IDictionary<string, object> values, string key, long expected, ref string invalidReason)
    {
        object boxed;
        if (!values.TryGetValue(key, out boxed) || !(boxed is long) || (long)boxed != expected)
        {
            invalidReason = key + "_body";
            return false;
        }
        return true;
    }

    private static string RequireString(IDictionary<string, object> values, string key, ref string invalidReason)
    {
        object boxed;
        if (!values.TryGetValue(key, out boxed) || !(boxed is string))
        {
            invalidReason = key + "_body";
            return null;
        }
        return (string)boxed;
    }

    private static bool MatchString(IDictionary<string, object> values, string key, string expected, ref string invalidReason)
    {
        string actual = RequireString(values, key, ref invalidReason);
        if (actual == null) return false;
        if (!string.Equals(actual, expected, StringComparison.Ordinal))
        {
            invalidReason = key + "_body";
            return false;
        }
        return true;
    }

    /// <summary>Compares a case-folding field (hostname/username) on the folded form of both sides.</summary>
    private static bool MatchFolded(IDictionary<string, object> values, string key, string expected, ref string invalidReason)
    {
        string actual = RequireString(values, key, ref invalidReason);
        if (actual == null) return false;
        if (!string.Equals(Fold(actual), Fold(expected), StringComparison.Ordinal))
        {
            invalidReason = key + "_body";
            return false;
        }
        return true;
    }

    private static string Fold(string value)
    {
        string text = value == null ? "" : value;
        return text.Normalize(NormalizationForm.FormC).ToLowerInvariant().Normalize(NormalizationForm.FormC);
    }

    private static bool IsJsonContentType(string contentType)
    {
        if (contentType == null) return false;
        int separator = contentType.IndexOf(';');
        string mediaType = (separator < 0 ? contentType : contentType.Substring(0, separator)).Trim();
        return string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsSha256Hash(string text)
    {
        if (text == null || text.Length != 7 + 64) return false;
        if (!text.StartsWith("sha256:", StringComparison.Ordinal)) return false;
        string hex = text.Substring(7);
        for (int i = 0; i < 64; i++)
        {
            char c = hex[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    /// <summary>Canonical decimal digits with an optional single leading minus, no plus, no leading zero.</summary>
    private static bool TryStrictInteger(string text, out long value)
    {
        value = 0;
        if (text == null || text.Length == 0 || text.Length > 20) return false;
        if (text[0] == '+') return false;
        int start = text[0] == '-' ? 1 : 0;
        if (start == text.Length) return false;
        for (int i = start; i < text.Length; i++)
            if (text[i] < '0' || text[i] > '9') return false;
        if (text[start] == '0' && text.Length - start > 1) return false;
        try
        {
            value = long.Parse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }
        catch (OverflowException)
        {
            return false;
        }
        return true;
    }

    private static string Sha256Hex(byte[] bytes)
    {
        using (SHA256 sha = SHA256.Create())
            return Hex(sha.ComputeHash(bytes));
    }

    private static string Hex(byte[] bytes)
    {
        StringBuilder text = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; i++)
            text.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
        return text.ToString();
    }

    private static HashSet<string> BuildSet(string[] values)
    {
        HashSet<string> set = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < values.Length; i++) set.Add(values[i]);
        return set;
    }

    private enum FlatFieldKind
    {
        String = 0,
        Number = 1,
        True = 2,
        False = 3,
        Null = 4
    }

    private struct FlatField
    {
        internal readonly string Key;
        internal readonly FlatFieldKind Kind;
        internal readonly string Text;

        internal FlatField(string key, FlatFieldKind kind, string text)
        {
            Key = key;
            Kind = kind;
            Text = text;
        }
    }

    /// <summary>
    /// A scalar-only flat JSON object parser (the effective flat projection):
    /// string/number/true/false/null values, numbers keep their raw text so the
    /// decimal fields can format through the same invariant pipeline as the
    /// server. Rejects nested values, duplicate keys, trailing content and
    /// malformed escapes (throws FormatException).
    /// </summary>
    private static class WatchV1FlatJson
    {
        internal static List<FlatField> Parse(string text)
        {
            if (text == null) throw new FormatException("flat JSON is required");
            Parser parser = new Parser(text);
            return parser.ParseDocument();
        }

        private sealed class Parser
        {
            private readonly string _text;
            private int _position;

            internal Parser(string text)
            {
                _text = text;
            }

            internal List<FlatField> ParseDocument()
            {
                List<FlatField> fields = new List<FlatField>(64);
                HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
                SkipWhitespace();
                Expect('{');
                SkipWhitespace();
                if (Take('}'))
                {
                    SkipWhitespace();
                    RequireEnd();
                    return fields;
                }
                while (true)
                {
                    SkipWhitespace();
                    string key = ParseString().Normalize(NormalizationForm.FormC);
                    if (seen.Contains(key)) throw new FormatException("duplicate flat JSON field: " + key);
                    seen.Add(key);
                    SkipWhitespace();
                    Expect(':');
                    SkipWhitespace();
                    FlatFieldKind kind;
                    string text;
                    ParseValue(out kind, out text);
                    fields.Add(new FlatField(key, kind, text));
                    SkipWhitespace();
                    if (Take('}')) break;
                    Expect(',');
                }
                SkipWhitespace();
                RequireEnd();
                return fields;
            }

            private void ParseValue(out FlatFieldKind kind, out string text)
            {
                kind = FlatFieldKind.Null;
                text = null;
                if (_position >= _text.Length) throw new FormatException("missing flat JSON value");
                char current = _text[_position];
                if (current == '"')
                {
                    text = ParseString();
                    kind = FlatFieldKind.String;
                    return;
                }
                if (current == '-' || current == '+' || (current >= '0' && current <= '9'))
                {
                    text = ParseNumber();
                    kind = FlatFieldKind.Number;
                    return;
                }
                if (current == 't') { Literal("true"); kind = FlatFieldKind.True; return; }
                if (current == 'f') { Literal("false"); kind = FlatFieldKind.False; return; }
                if (current == 'n') { Literal("null"); kind = FlatFieldKind.Null; return; }
                if (current == '{' || current == '[')
                    throw new FormatException("nested values are not supported by the flat projection");
                throw new FormatException("invalid flat JSON value");
            }

            private string ParseNumber()
            {
                int start = _position;
                if (_position < _text.Length && _text[_position] == '-') _position++;
                while (_position < _text.Length && _text[_position] >= '0' && _text[_position] <= '9') _position++;
                if (_position < _text.Length && _text[_position] == '.')
                {
                    _position++;
                    while (_position < _text.Length && _text[_position] >= '0' && _text[_position] <= '9') _position++;
                }
                if (_position < _text.Length && (_text[_position] == 'e' || _text[_position] == 'E'))
                {
                    _position++;
                    if (_position < _text.Length && (_text[_position] == '+' || _text[_position] == '-')) _position++;
                    int digits = _position;
                    while (_position < _text.Length && _text[_position] >= '0' && _text[_position] <= '9') _position++;
                    if (digits == _position) throw new FormatException("flat JSON exponent has no digits");
                }
                return _text.Substring(start, _position - start);
            }

            private string ParseString()
            {
                Expect('"');
                StringBuilder value = new StringBuilder();
                while (_position < _text.Length)
                {
                    char current = _text[_position++];
                    if (current == '"') return value.ToString();
                    if (current < 0x20) throw new FormatException("unescaped flat JSON control character");
                    if (current == '\\')
                    {
                        if (_position >= _text.Length) throw new FormatException("incomplete flat JSON escape");
                        char escape = _text[_position++];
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
                            case 'u': AppendUnicodeEscape(value); break;
                            default: throw new FormatException("invalid flat JSON escape");
                        }
                        continue;
                    }
                    if (char.IsHighSurrogate(current))
                    {
                        if (_position >= _text.Length || !char.IsLowSurrogate(_text[_position]))
                            throw new FormatException("unpaired flat JSON high surrogate");
                        value.Append(current);
                        value.Append(_text[_position++]);
                        continue;
                    }
                    if (char.IsLowSurrogate(current)) throw new FormatException("unpaired flat JSON low surrogate");
                    value.Append(current);
                }
                throw new FormatException("unterminated flat JSON string");
            }

            private void AppendUnicodeEscape(StringBuilder value)
            {
                char first = UnicodeEscapeChar();
                if (char.IsHighSurrogate(first))
                {
                    if (_position + 1 >= _text.Length || _text[_position] != '\\' || _text[_position + 1] != 'u')
                        throw new FormatException("high surrogate requires a low surrogate escape");
                    _position += 2;
                    char second = UnicodeEscapeChar();
                    if (!char.IsLowSurrogate(second)) throw new FormatException("invalid low surrogate escape");
                    value.Append(first);
                    value.Append(second);
                    return;
                }
                if (char.IsLowSurrogate(first)) throw new FormatException("unpaired low surrogate escape");
                value.Append(first);
            }

            private char UnicodeEscapeChar()
            {
                if (_position + 4 > _text.Length) throw new FormatException("incomplete Unicode escape");
                int value = 0;
                for (int i = 0; i < 4; i++)
                {
                    int digit = HexOf(_text[_position++]);
                    if (digit < 0) throw new FormatException("invalid Unicode escape");
                    value = (value << 4) | digit;
                }
                return (char)value;
            }

            private static int HexOf(char value)
            {
                if (value >= '0' && value <= '9') return value - '0';
                if (value >= 'a' && value <= 'f') return value - 'a' + 10;
                if (value >= 'A' && value <= 'F') return value - 'A' + 10;
                return -1;
            }

            private void Literal(string expected)
            {
                if (_position + expected.Length > _text.Length
                    || string.CompareOrdinal(_text, _position, expected, 0, expected.Length) != 0)
                    throw new FormatException("invalid flat JSON literal");
                _position += expected.Length;
            }

            private void SkipWhitespace()
            {
                while (_position < _text.Length)
                {
                    char current = _text[_position];
                    if (current != ' ' && current != '\t' && current != '\r' && current != '\n') break;
                    _position++;
                }
            }

            private bool Take(char expected)
            {
                if (_position < _text.Length && _text[_position] == expected)
                {
                    _position++;
                    return true;
                }
                return false;
            }

            private void Expect(char expected)
            {
                if (!Take(expected)) throw new FormatException("expected flat JSON character '" + expected + "'");
            }

            private void RequireEnd()
            {
                if (_position != _text.Length) throw new FormatException("trailing flat JSON content");
            }
        }
    }
}

/// <summary>
/// The correlated Watch v1 policy transport (spec 8.1): at most one policy
/// network operation in flight per transport instance, one terminal completion
/// per attempt, and only the current attempt's signed responses can change
/// any state.
/// </summary>
public interface IWatchV1Transport
{
    WatchV1Correlation Correlation { get; }
    WatchV1TimeRecovery Time { get; }

    /// <summary>
    /// Starts one HTTP attempt. Aborts the previous still-in-flight attempt of
    /// this transport (the single policy operation in flight), allocates a fresh
    /// requestId/nonce/requestSeq, signs the request and drives the APM chain.
    /// The callback is invoked at most once for the attempt's terminal state,
    /// never on the Begin caller's thread for a synchronous wire start failure.
    ///
    /// Begin must NOT be called concurrently with itself on one transport: the
    /// supervisor serializes its policy attempts (spec 8.1 single-in-flight)
    /// and the transport only enforces the previous-attempt abort, not Begin
    /// serialization. Re-entrant Begin from inside a completion callback is
    /// fine (the callback is invoked with no transport lock held).
    /// </summary>
    WatchV1Attempt Begin(WatchV1TransportCall call, WatchV1TransportCallback onCompleted);

    /// <summary>Aborts the current in-flight attempt: its local callback can never be current afterwards.</summary>
    void AbortCurrent();
}

/// <summary>
/// The .NET 3.5 APM transport. No blocking GetResponse, no WaitOne, no
/// Thread.Sleep drives the state machine: BeginGetRequestStream (POST only) /
/// BeginGetResponse / End run on wire threads, the total HTTP timeout of
/// timeoutMs + 7000 ms is enforced by a one-shot timer that Aborts the request,
/// and Abort invalidates the local callback (the attempt can never complete as
/// current again). Each attempt owns exactly one terminal completion
/// (Interlocked CAS); a late or duplicated wire callback is swallowed. The
/// trusted time is fed ONLY from the current attempt's signed
/// 200/204/clock_skew completion, and a time-store persistence failure never
/// blocks the completion delivery.
/// </summary>
public sealed class WatchV1ApmTransport : IWatchV1Transport
{
    /// <summary>Spec 6.1: the Watch URI bound.</summary>
    public const int MaxUriBytes = 4096;

    /// <summary>Spec 8.1: the total HTTP timeout is timeoutMs + 7000 ms.</summary>
    public const long TimeoutOverheadMs = 7000;

    /// <summary>Spec 6.1: the client sends the watch timeout inside 25000..30000.</summary>
    public const long MinWatchTimeoutMs = 25000;
    public const long MaxWatchTimeoutMs = 30000;

    /// <summary>The fixed ASCII watch path (the only endpoint carrying timeoutMs).</summary>
    public const string WatchPath = "/api/policy/watch";

    private const string KeyIdHeader = "X-NetGuard-Key-Id";
    private const string TimestampHeader = "X-NetGuard-Timestamp";
    private const string NonceHeader = "X-NetGuard-Nonce";
    private const string SignatureHeader = "X-NetGuard-Signature";
    private const string ClockSkewCode = "clock_skew";

    private readonly IWatchV1HttpWire _wire;
    private readonly string _keyId;
    private readonly byte[] _secret;
    private readonly IWatchV1WallClock _wall;
    private readonly WatchV1TimeRecovery _time;
    private readonly WatchV1ResponseValidator _validator;
    private readonly object _gate = new object();
    private AttemptState _current;

    public WatchV1ApmTransport(IWatchV1HttpWire wire, string keyId, byte[] deviceSecret,
        IWatchV1WallClock wallClock, WatchV1TimeRecovery timeRecovery)
        : this(wire, keyId, deviceSecret, wallClock, timeRecovery, null)
    {
    }

    /// <summary>
    /// Fix round 1 (I2): share ONE process identity - the clientWatchId comes from it and every
    /// Begin draws the next GLOBAL requestSeq from it; each transport keeps its own single
    /// in-flight attempt and its own AbortCurrent (the channels never abort each other). A null
    /// identity keeps the per-transport identity (the dormant production wiring until the
    /// factory threads the process identity).
    /// </summary>
    public WatchV1ApmTransport(IWatchV1HttpWire wire, string keyId, byte[] deviceSecret,
        IWatchV1WallClock wallClock, WatchV1TimeRecovery timeRecovery, WatchV1ProcessIdentity processIdentity)
    {
        if (wire == null) throw new ArgumentNullException("wire");
        if (string.IsNullOrEmpty(keyId)) throw new ArgumentException("keyId is required", "keyId");
        if (deviceSecret == null) throw new ArgumentNullException("deviceSecret");
        if (wallClock == null) throw new ArgumentNullException("wallClock");
        if (timeRecovery == null) throw new ArgumentNullException("timeRecovery");
        _wire = wire;
        _keyId = keyId;
        _secret = (byte[])deviceSecret.Clone();
        _wall = wallClock;
        _time = timeRecovery;
        _validator = new WatchV1ResponseValidator(keyId, deviceSecret);
        // ONE clientWatchId per Service process (spec 8.1): with a shared process identity every
        // transport of the process carries it; without one the transport keeps its own (legacy).
        Correlation = processIdentity != null
            ? new WatchV1Correlation(processIdentity.ClientWatchId, processIdentity)
            : new WatchV1Correlation(WatchV1RandomIds.NewHex32());
    }

    public WatchV1Correlation Correlation { get; private set; }
    public WatchV1TimeRecovery Time { get { return _time; } }

    public WatchV1Attempt Begin(WatchV1TransportCall call, WatchV1TransportCallback onCompleted)
    {
        if (call == null) throw new ArgumentNullException("call");
        if (onCompleted == null) throw new ArgumentNullException("onCompleted");
        ValidateCall(call);

        WatchV1Attempt attempt = Correlation.Begin(call.IdentityGeneration);

        // Abort the previous in-flight attempt FIRST (spec 8.1: at most one
        // policy network operation in flight). No locks are held while the
        // scripted wire may deliver the previous completion inline.
        AttemptState previous;
        lock (_gate)
        {
            previous = _current;
            _current = null;
        }
        AbortState(previous);

        string timestamp = WatchV1Timestamp.FormatUnixMs(_time.TrustedUnixMs(_wall.UtcNowUnixMs));
        // Fix round 1 (C1/spec 6.1): the POST body is built AFTER the attempt ids exist - all
        // common fields (including clientWatchId/requestId/requestSeq) live in the JSON top level.
        if (call.BodyFactory != null)
        {
            call.Body = call.BodyFactory(attempt);
            if (call.Body == null) call.Body = new byte[0];
        }
        ValidateBody(call);
        string url = BuildUrl(call, attempt);
        long totalTimeoutMs = call.TimeoutMs + TimeoutOverheadMs;
        WatchV1Request protocol = BuildProtocolRequest(call, attempt, timestamp);
        string signature = WatchV1Crypto.HmacBase64(_secret, WatchV1Canonical.RequestBytes(protocol));

        AttemptState state = new AttemptState(attempt, call, onCompleted, totalTimeoutMs);
        lock (_gate) { _current = state; }
        try
        {
            IWatchV1HttpRequest request = _wire.Create(call.Method, url, totalTimeoutMs);
            state.Request = request;
            request.SetHeader(KeyIdHeader, _keyId);
            request.SetHeader(TimestampHeader, timestamp);
            request.SetHeader(NonceHeader, attempt.Nonce);
            request.SetHeader(SignatureHeader, signature);
            if (call.Body.Length > 0)
            {
                request.SetContentType("application/json; charset=utf-8");
                request.SetContentLength(call.Body.Length);
            }
            // A one-shot timer enforces the total timeout: no blocking wait anywhere.
            state.TimeoutTimer = new Timer(OnTimeout, state, totalTimeoutMs, Timeout.Infinite);
            if (call.Body.Length > 0) request.BeginGetRequestStream(OnRequestStream, state);
            else request.BeginGetResponse(OnResponse, state);
        }
        catch (Exception ex)
        {
            // A synchronous wire start failure (bad URL, security refusal):
            // complete on the thread pool so the callback never re-enters Begin.
            state.DisposeTimer();
            lock (_gate) { if (object.ReferenceEquals(_current, state)) _current = null; }
            Exception failure = ex;
            AttemptState captured = state;
            ThreadPool.QueueUserWorkItem(delegate
            {
                FinishError(captured, WatchV1CompletionKind.NetworkFailure, failure);
            });
        }
        return attempt;
    }

    public void AbortCurrent()
    {
        AttemptState current;
        lock (_gate) { current = _current; }
        AbortState(current);
    }

    private void OnRequestStream(IAsyncResult result)
    {
        AttemptState state = result.AsyncState as AttemptState;
        if (state == null) return;
        try
        {
            IWatchV1HttpRequest request = state.Request;
            using (Stream stream = request.EndGetRequestStream(result))
            {
                stream.Write(state.Call.Body, 0, state.Call.Body.Length);
            }
            request.BeginGetResponse(OnResponse, state);
        }
        catch (Exception ex)
        {
            FinishWireError(state, ex);
        }
    }

    private void OnResponse(IAsyncResult result)
    {
        AttemptState state = result.AsyncState as AttemptState;
        if (state == null) return;
        try
        {
            IWatchV1WebResponse response = state.Request.EndGetResponse(result);
            byte[] body;
            try { body = ReadBody(response); }
            finally { response.Dispose(); }
            FinishResponse(state, response, body);
        }
        catch (Exception ex)
        {
            FinishWireError(state, ex);
        }
    }

    private void OnTimeout(object obj)
    {
        AttemptState state = obj as AttemptState;
        if (state == null) return;
        Interlocked.Exchange(ref state.TimedOut, 1);
        state.DisposeTimer();
        AbortState(state);
    }

    private void FinishResponse(AttemptState state, IWatchV1WebResponse response, byte[] body)
    {
        int status = response.StatusCode;
        WatchV1CompletionKind kind;
        string invalidReason;
        WatchV1ValidatedResponse validated = _validator.TryValidate(state.Attempt, state.Call,
            status, response.ContentType, response.Header, body, out kind, out invalidReason);
        Finish(state, kind, status, invalidReason, validated, null);
    }

    private void FinishWireError(AttemptState state, Exception error)
    {
        WebException webError = error as WebException;
        if (webError != null && webError.Status == WebExceptionStatus.RequestCanceled)
        {
            // The timer aborts with RequestCanceled (timeout); any other
            // RequestCanceled came from an explicit Abort.
            WatchV1CompletionKind kind = Thread.VolatileRead(ref state.TimedOut) != 0
                ? WatchV1CompletionKind.Timeout
                : WatchV1CompletionKind.Aborted;
            Finish(state, kind, -1, null, null, error);
            return;
        }
        Finish(state, WatchV1CompletionKind.NetworkFailure, -1, null, null, error);
    }

    private void FinishError(AttemptState state, WatchV1CompletionKind kind, Exception error)
    {
        Finish(state, kind, -1, null, null, error);
    }

    /// <summary>
    /// The single delivery point: exactly one terminal completion per attempt
    /// (CAS), IsCurrent evaluated at delivery time (never aborted AND still
    /// the correlation's current attempt), the trusted time fed only from a
    /// current signed 200/204/clock_skew, and the user callback invoked with no
    /// transport lock held (it may Begin the next attempt re-entrantly).
    /// </summary>
    private void Finish(AttemptState state, WatchV1CompletionKind kind, int status,
        string invalidReason, WatchV1ValidatedResponse validated, Exception error)
    {
        if (Interlocked.CompareExchange(ref state.Phase, 1, 0) != 0) return;
        state.DisposeTimer();
        lock (_gate)
        {
            if (object.ReferenceEquals(_current, state)) _current = null;
        }
        bool isCurrent = Thread.VolatileRead(ref state.Aborted) == 0
            && Correlation.IsCurrent(state.Attempt.Id, state.Attempt.Nonce);
        if (isCurrent && validated != null && kind == WatchV1CompletionKind.ValidResponse)
        {
            if (validated.Status == 200 || validated.Status == 204
                || (validated.Status == 401
                    && string.Equals(validated.ErrorCode, ClockSkewCode, StringComparison.Ordinal)))
            {
                // Only the CURRENT request's signed 200/204/clock_skew supplies
                // time (spec 11.3). A time-store persistence failure never
                // blocks the completion delivery.
                try { _time.ObserveSample(validated.ServerTimeUnixMs, _wall.UtcNowUnixMs); }
                catch (Exception) { }
            }
        }
        WatchV1AttemptCompletion completion = new WatchV1AttemptCompletion(
            isCurrent, state.Attempt, kind, status, invalidReason, validated, error);
        try { state.Callback(completion); }
        catch (Exception) { }
    }

    private void AbortState(AttemptState state)
    {
        if (state == null) return;
        if (Interlocked.CompareExchange(ref state.Aborted, 1, 0) != 0) return;
        state.DisposeTimer();
        IWatchV1HttpRequest request = state.Request;
        if (request != null)
        {
            try { request.Abort(); }
            catch (Exception) { }
        }
    }

    private static byte[] ReadBody(IWatchV1WebResponse response)
    {
        using (Stream stream = response.OpenBody())
        using (MemoryStream buffer = new MemoryStream(4096))
        {
            byte[] chunk = new byte[8192];
            int limit = WatchV1ResponseValidator.MaxResponseBytes + 1;
            while (true)
            {
                int read = stream.Read(chunk, 0, chunk.Length);
                if (read <= 0) break;
                buffer.Write(chunk, 0, read);
                if (buffer.Length > limit) break;
            }
            return buffer.ToArray();
        }
    }

    private static void ValidateCall(WatchV1TransportCall call)
    {
        if (call.Method != "GET" && call.Method != "POST")
            throw new ArgumentException("method must be GET or POST", "call");
        if (string.IsNullOrEmpty(call.Path) || call.Path[0] != '/')
            throw new ArgumentException("path must start with '/'", "call");
        if (string.IsNullOrEmpty(call.UrlBase))
            throw new ArgumentException("urlBase is required", "call");
        if (!call.UrlBase.StartsWith("http://", StringComparison.Ordinal)
            && !call.UrlBase.StartsWith("https://", StringComparison.Ordinal))
            throw new ArgumentException("urlBase must be an absolute http(s) URL", "call");
        if (call.UrlBase[call.UrlBase.Length - 1] == '/')
            throw new ArgumentException("urlBase must not end with '/'", "call");
        if (string.IsNullOrEmpty(call.DeviceId))
            throw new ArgumentException("deviceId is required", "call");
        if (string.IsNullOrEmpty(call.Hostname))
            throw new ArgumentException("hostname is required", "call");
        if (call.SessionId < 0 || call.LogonId < 0)
            throw new ArgumentException("sessionId and logonId must not be negative", "call");
        if (call.IdentityGeneration < 1)
            throw new ArgumentException("identityGeneration starts at 1", "call");
        if (string.Equals(call.Path, WatchPath, StringComparison.Ordinal))
        {
            if (call.TimeoutMs < MinWatchTimeoutMs || call.TimeoutMs > MaxWatchTimeoutMs)
                throw new ArgumentException("watch timeoutMs must be 25000..30000", "call");
        }
        else if (call.TimeoutMs != 0)
        {
            throw new ArgumentException("only the watch endpoint carries timeoutMs (materialized as 0)", "call");
        }
    }

    /// <summary>
    /// Fix round 1 (C1): the body rules run AFTER the POST body factory - the factory needs the
    /// attempt ids allocated inside Begin, so a POST body can only be validated once built.
    /// </summary>
    private static void ValidateBody(WatchV1TransportCall call)
    {
        if (call.Body == null) call.Body = new byte[0];
        if (call.Method == "GET" && call.Body.Length > 0)
            throw new ArgumentException("a GET body must be empty", "call");
        if (call.Method == "POST")
        {
            if (call.Body.Length == 0)
                throw new ArgumentException("a POST requires a body", "call");
            if (call.Body.Length > WatchV1ResponseValidator.MaxRequestBytes)
                throw new ArgumentException("the POST body exceeds the 64 KiB bound", "call");
        }
    }

    private WatchV1Request BuildProtocolRequest(WatchV1TransportCall call, WatchV1Attempt attempt, string timestamp)
    {
        WatchV1Tuple applied = call.AppliedTuple ?? new WatchV1Tuple();
        WatchV1Request request = new WatchV1Request();
        request.Method = call.Method;
        request.Path = call.Path;
        request.WatchVersion = 1;
        request.DeviceId = call.DeviceId;
        request.Hostname = call.Hostname;
        request.Username = call.Username;
        request.SessionId = call.SessionId;
        request.LogonId = call.LogonId;
        request.IdentityGeneration = call.IdentityGeneration;
        request.Tuple.PolicyId = applied.PolicyId;
        request.Tuple.EffectiveRev = applied.EffectiveRev;
        request.Tuple.EffectiveHash = applied.EffectiveHash;
        request.TimeoutMs = call.TimeoutMs;
        request.ClientWatchId = attempt.ClientWatchId;
        request.RequestId = attempt.Id;
        request.RequestSeq = attempt.RequestSeq;
        request.KeyId = _keyId;
        request.Timestamp = timestamp;
        request.Nonce = attempt.Nonce;
        request.Body = call.Body;
        return request;
    }

    private static string BuildUrl(WatchV1TransportCall call, WatchV1Attempt attempt)
    {
        if (string.Equals(call.Method, "POST", StringComparison.Ordinal))
        {
            // Fix round 1 (C1/spec 6.1): a POST carries ALL common fields in the JSON body -
            // the URL is ONLY the base + path (an empty query; the old query-carried shape is
            // rejected by the server, there is no dual protocol).
            string postUrl = call.UrlBase + call.Path;
            if (postUrl.Length > MaxUriBytes)
                throw new ArgumentException("the Watch URI exceeds " + MaxUriBytes + " bytes", "call");
            return postUrl;
        }
        WatchV1Tuple applied = call.AppliedTuple ?? new WatchV1Tuple();
        StringBuilder b = new StringBuilder(256);
        b.Append(call.UrlBase).Append(call.Path).Append('?');
        AppendQueryField(b, "watchVersion", "1");
        AppendQueryField(b, "deviceId", call.DeviceId);
        AppendQueryField(b, "hostname", call.Hostname);
        AppendQueryField(b, "username", call.Username);
        AppendQueryField(b, "sessionId", call.SessionId.ToString(CultureInfo.InvariantCulture));
        AppendQueryField(b, "logonId", call.LogonId.ToString(CultureInfo.InvariantCulture));
        AppendQueryField(b, "identityGeneration", call.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
        AppendQueryField(b, "policyId", applied.PolicyId);
        AppendQueryField(b, "effectiveRev", applied.EffectiveRev.ToString(CultureInfo.InvariantCulture));
        AppendQueryField(b, "effectiveHash", applied.EffectiveHash);
        if (string.Equals(call.Path, WatchPath, StringComparison.Ordinal))
            AppendQueryField(b, "timeoutMs", call.TimeoutMs.ToString(CultureInfo.InvariantCulture));
        AppendQueryField(b, "clientWatchId", attempt.ClientWatchId);
        AppendQueryField(b, "requestId", attempt.Id);
        AppendQueryField(b, "requestSeq", attempt.RequestSeq.ToString(CultureInfo.InvariantCulture));
        string url = b.ToString();
        // Percent-encoding keeps the URL pure ASCII, so chars == bytes.
        if (url.Length > MaxUriBytes)
            throw new ArgumentException("the Watch URI exceeds " + MaxUriBytes + " bytes", "call");
        return url;
    }

    /// <summary>
    /// Percent-encodes one query field so the server's strict single decode
    /// round trips it: everything outside the unreserved set becomes %XX UTF-8
    /// (a space is %20, never '+', which the server reads as a literal plus).
    /// </summary>
    private static void AppendQueryField(StringBuilder b, string name, string value)
    {
        if (b[b.Length - 1] != '?') b.Append('&');
        b.Append(name).Append('=');
        if (value == null || value.Length == 0) return;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (IsUnreserved(c))
            {
                b.Append(c);
                continue;
            }
            byte[] bytes = Encoding.UTF8.GetBytes(c.ToString());
            for (int j = 0; j < bytes.Length; j++)
                b.Append('%').Append(bytes[j].ToString("X2", CultureInfo.InvariantCulture));
        }
    }

    private static bool IsUnreserved(char c)
    {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return true;
        return c == '-' || c == '.' || c == '_' || c == '~';
    }

    private sealed class AttemptState
    {
        internal readonly WatchV1Attempt Attempt;
        internal readonly WatchV1TransportCall Call;
        internal readonly WatchV1TransportCallback Callback;
        internal readonly long TotalTimeoutMs;
        internal IWatchV1HttpRequest Request;
        internal Timer TimeoutTimer;

        // 0 = in flight, 1 = terminal (exactly-once delivery via CAS).
        internal int Phase;

        // 1 once Abort was requested (the completion can never be current).
        internal int Aborted;

        // 1 once the total-timeout timer fired (RequestCanceled -> Timeout).
        internal int TimedOut;

        internal AttemptState(WatchV1Attempt attempt, WatchV1TransportCall call,
            WatchV1TransportCallback callback, long totalTimeoutMs)
        {
            Attempt = attempt;
            Call = call;
            Callback = callback;
            TotalTimeoutMs = totalTimeoutMs;
        }

        internal void DisposeTimer()
        {
            Timer timer = Interlocked.Exchange(ref TimeoutTimer, null);
            if (timer != null)
            {
                try { timer.Dispose(); }
                catch (Exception) { }
            }
        }
    }
}
