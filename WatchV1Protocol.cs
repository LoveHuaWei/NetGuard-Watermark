using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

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
