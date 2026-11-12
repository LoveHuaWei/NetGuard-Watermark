using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

internal static class WatchV1ClientTests
{
    private sealed class TestEntry
    {
        internal readonly string Name;
        internal readonly string Suite;
        internal readonly Action Body;

        internal TestEntry(string name, string suite, Action body)
        {
            Name = name;
            Suite = suite;
            Body = body;
        }
    }

    private static List<TestEntry> RegisteredTests()
    {
        List<TestEntry> tests = new List<TestEntry>();
        tests.Add(new TestEntry("Runner_UnknownSuiteFails", "Protocol", Runner_UnknownSuiteFails));
        tests.Add(new TestEntry("Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes", "Protocol", Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes));
        tests.Add(new TestEntry("Protocol_VersionAndFullPolicyVectorsMatch", "Protocol", Protocol_VersionAndFullPolicyVectorsMatch));
        tests.Add(new TestEntry("Protocol_Response204AndClockSkewVectorsMatch", "Protocol", Protocol_Response204AndClockSkewVectorsMatch));
        tests.Add(new TestEntry("Protocol_Utf8LengthNfcAndInteger64AreExact", "Protocol", Protocol_Utf8LengthNfcAndInteger64AreExact));
        tests.Add(new TestEntry("Protocol_DuplicateUnknownAndInvalidUtf8AreRejected", "Protocol", Protocol_DuplicateUnknownAndInvalidUtf8AreRejected));
        tests.Add(new TestEntry("Protocol_NullAllowedFieldsCannotDisableStrictSchema", "Protocol", Protocol_NullAllowedFieldsCannotDisableStrictSchema));
        return tests;
    }

    private static int SelectTests(IList<TestEntry> entries, string suite, List<TestEntry> selected)
    {
        bool all = suite == null || string.Equals(suite, "All", StringComparison.OrdinalIgnoreCase);
        for (int i = 0; i < entries.Count; i++)
        {
            if (all || string.Equals(entries[i].Suite, suite, StringComparison.OrdinalIgnoreCase))
                selected.Add(entries[i]);
        }
        return selected.Count == 0 ? 2 : 0;
    }

    private static void Runner_UnknownSuiteFails()
    {
        List<TestEntry> registered = RegisteredTests();
        List<TestEntry> selected = new List<TestEntry>();
        Expect(SelectTests(registered, "suite-does-not-exist", selected) == 2 && selected.Count == 0,
            "unknown client suite did not return exit code 2");
        selected.Clear();
        Expect(SelectTests(new List<TestEntry>(), "Protocol", selected) == 2 && selected.Count == 0,
            "zero matching client tests did not return exit code 2");
        selected.Clear();
        Expect(SelectTests(registered, "All", selected) == 0 && selected.Count == registered.Count,
            "reserved All suite did not select the complete client suite");
        Console.WriteLine("PASS Runner_UnknownSuiteFails");
    }

    private static void Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes()
    {
        WatchV1Request omitted = WatchDefault();
        byte[] expected = Bytes(ExpectedWatchCanonical());
        AssertBytes(expected, WatchV1Canonical.RequestBytes(omitted), "default Watch canonical bytes");
        WatchV1Request explicitTimeout = WatchDefault();
        explicitTimeout.TimeoutMs = 28000;
        AssertBytes(expected, WatchV1Canonical.RequestBytes(explicitTimeout), "explicit default timeout canonical bytes");
        AssertHex("6359cf7a342869a359c0f66bb376eab94b7985a5adc03112d14c23b2b198b4a3", RequestHmac(omitted));
        explicitTimeout.TimeoutMs = 25000;
        Expect(ContainsBytes(WatchV1Canonical.RequestBytes(explicitTimeout), Bytes("timeoutMs=5:25000\n")), "25000 ms boundary missing");
        explicitTimeout.TimeoutMs = 30000;
        Expect(ContainsBytes(WatchV1Canonical.RequestBytes(explicitTimeout), Bytes("timeoutMs=5:30000\n")), "30000 ms boundary missing");
        Console.WriteLine("PASS Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes");
    }

    private static void Protocol_VersionAndFullPolicyVectorsMatch()
    {
        WatchV1Request version = WatchDefault();
        version.Path = "/api/policy/version";
        version.TimeoutMs = 0;
        AssertHex("c3dd5393280a5aedd6d3d31b7e8466ca1500a6e834f17973ece013a13f6d53f8", RequestHmac(version));
        Expect(ContainsBytes(WatchV1Canonical.RequestBytes(version), Bytes("timeoutMs=1:0\n")), "version timeout was not materialized as zero");
        WatchV1Request fullPolicy = WatchDefault();
        fullPolicy.Path = "/api/policy";
        fullPolicy.TimeoutMs = 0;
        AssertHex("2b81e92a03b5ffe3e343bb910753870bc0c5ddfe698446a29f2b77ffddfa58af", RequestHmac(fullPolicy));

        WatchV1Policy policy = new WatchV1Policy();
        policy.PolicyId = "pol-default-01";
        policy.Fields["z"] = null;
        policy.Fields["i"] = 2147483648L;
        policy.Fields["b"] = true;
        policy.Fields["a"] = "e\u0301";
        string expected = "NGPOL1\n" +
            "key=1:a\ntype=1:s\nvalue=2:\u00e9\n" +
            "key=1:b\ntype=1:b\nvalue=4:true\n" +
            "key=1:i\ntype=1:i\nvalue=10:2147483648\n" +
            "key=1:z\ntype=1:n\nvalue=4:null\n" +
            "policyId=14:pol-default-01\n";
        AssertBytes(Bytes(expected), WatchV1Canonical.PolicyBytes(policy), "NGPOL1 canonical bytes");
        Console.WriteLine("PASS Protocol_VersionAndFullPolicyVectorsMatch");
    }

    private static void Protocol_Response204AndClockSkewVectorsMatch()
    {
        WatchV1Response unchanged = Response204();
        AssertHex("b3f3a5164efdc94a65fbadf71708793951fa9ea44576200f90da38ae04576e03", ResponseHmac(unchanged));
        AssertHex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Sha256Hex(unchanged.Body));
        WatchV1Response skew = ClockSkew();
        AssertHex("6591bbe731909ed7cc03fd573f36662ad518e3036a1e328dcc1f9d2e519720f9", Sha256Hex(skew.Body));
        AssertHex("50c728b2b1c9dbefae9040e157926e08c2197c3bf8de16dbe6ec55ec8ab57202", ResponseHmac(skew));
        byte[] signature = Convert.FromBase64String(WatchV1Crypto.HmacBase64(Secret(), WatchV1Canonical.ResponseBytes(skew)));
        byte[] same = (byte[])signature.Clone();
        Expect(WatchV1Crypto.FixedTimeEquals(signature, same), "equal signatures rejected");
        same[0] ^= 1;
        Expect(!WatchV1Crypto.FixedTimeEquals(signature, same), "tampered signature accepted");
        Expect(!WatchV1Crypto.FixedTimeEquals(signature, new byte[signature.Length - 1]), "different length signature accepted");
        Console.WriteLine("PASS Protocol_Response204AndClockSkewVectorsMatch");
    }

    private static void Protocol_Utf8LengthNfcAndInteger64AreExact()
    {
        Expect(WatchV1StrictJson.Int64("2147483648") == 2147483648L, "2147483648 lost integer precision");
        Expect(WatchV1StrictJson.Int64("9223372036854775807") == long.MaxValue, "Int64.MaxValue lost integer precision");
        IDictionary<string, object> values = WatchV1StrictJson.ParseObject(
            Bytes("{\"small\":2147483648,\"big\":9223372036854775807}"), "small", "big");
        Expect(values["small"] is long && (long)values["small"] == 2147483648L, "JSON 2147483648 crossed double");
        Expect(values["big"] is long && (long)values["big"] == long.MaxValue, "JSON Int64.MaxValue crossed double");
        ExpectReject(delegate { WatchV1StrictJson.Int64("9223372036854775808"); }, "overflow accepted");
        ExpectReject(delegate { WatchV1StrictJson.Int64("1.0"); }, "floating point accepted as integer");
        ExpectReject(delegate { WatchV1StrictJson.Int64("1e3"); }, "exponent accepted as integer");
        ExpectReject(delegate { WatchV1StrictJson.Int64("+1"); }, "leading plus accepted");
        ExpectReject(delegate { WatchV1StrictJson.Int64("01"); }, "leading zero accepted");

        WatchV1Request unicode = WatchDefault();
        unicode.Username = "e\u0301=:\n\u96ea";
        byte[] canonical = WatchV1Canonical.RequestBytes(unicode);
        Expect(ContainsBytes(canonical, Bytes("username=8:\u00e9=:\n\u96ea\n")), "NFC or UTF-8 byte length is incorrect");
        unicode.Username = "E\u0301";
        Expect(ContainsBytes(WatchV1Canonical.RequestBytes(unicode), Bytes("username=2:\u00e9\n")), "invariant username case-fold missing");
        unicode = WatchDefault();
        unicode.Hostname = "PC-001";
        Expect(ContainsBytes(WatchV1Canonical.RequestBytes(unicode), Bytes("hostname=6:pc-001\n")), "invariant hostname case-fold missing");
        Console.WriteLine("PASS Protocol_Utf8LengthNfcAndInteger64AreExact");
    }

    private static void Protocol_DuplicateUnknownAndInvalidUtf8AreRejected()
    {
        ExpectReject(delegate { WatchV1StrictJson.ParseObject(Bytes("{\"a\":1,\"a\":2}"), "a"); }, "duplicate JSON field accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseObject(Bytes("{\"a\":1,\"\\u0061\":2}"), "a"); }, "escaped duplicate JSON field accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseObject(Bytes("{\"b\":1}"), "a"); }, "unknown JSON field accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseObject(Bytes("{\"a\":{}}"), "a"); }, "nested JSON value accepted");
        ExpectReject(delegate
        {
            WatchV1StrictJson.ParseObject(new byte[] { 123, 34, 97, 34, 58, 34, 195, 40, 34, 125 }, "a");
        }, "invalid UTF-8 JSON accepted");

        ExpectReject(delegate { WatchV1StrictJson.ParseQuery("a=1&a=2", "a"); }, "duplicate query field accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseQuery("a=1&%61=2", "a"); }, "encoded duplicate query field accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseQuery("b=1", "a"); }, "unknown query field accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseQuery("a=%C3%28", "a"); }, "invalid UTF-8 query accepted");
        ExpectReject(delegate { WatchV1StrictJson.ParseQuery("a=%ZZ", "a"); }, "invalid percent escape accepted");
        IDictionary<string, string> decoded = WatchV1StrictJson.ParseQuery(
            "username=a+b&policyId=x%2By&effectiveHash=%252B", "username", "policyId", "effectiveHash");
        Expect(decoded["username"] == "a+b", "literal plus was decoded as space");
        Expect(decoded["policyId"] == "x+y", "percent-encoded plus was not decoded");
        Expect(decoded["effectiveHash"] == "%2B", "query was percent-decoded more than once");
        Console.WriteLine("PASS Protocol_DuplicateUnknownAndInvalidUtf8AreRejected");
    }

    private static void Protocol_NullAllowedFieldsCannotDisableStrictSchema()
    {
        ExpectReject(delegate
        {
            WatchV1StrictJson.ParseObject(Bytes("{\"unexpected\":1}"), (string[])null);
        }, "null JSON allowlist disabled strict schema");
        ExpectReject(delegate
        {
            WatchV1StrictJson.ParseQuery("unexpected=1", (string[])null);
        }, "null query allowlist disabled strict schema");
        Console.WriteLine("PASS Protocol_NullAllowedFieldsCannotDisableStrictSchema");
    }

    private static WatchV1Request WatchDefault()
    {
        WatchV1Request request = new WatchV1Request();
        request.Method = "GET";
        request.Path = "/api/policy/watch";
        request.WatchVersion = 1;
        request.DeviceId = "PC-001";
        request.Hostname = "pc-001";
        request.Username = "";
        request.SessionId = 0L;
        request.LogonId = 0L;
        request.IdentityGeneration = 7L;
        request.Tuple = CommonTuple();
        request.ClientWatchId = "000102030405060708090a0b0c0d0e0f";
        request.RequestId = "101112131415161718191a1b1c1d1e1f";
        request.RequestSeq = 9L;
        request.KeyId = "key-001";
        request.Timestamp = "2026-11-12T00:00:00.000Z";
        request.Nonce = "202122232425262728292a2b2c2d2e2f";
        request.Body = new byte[0];
        return request;
    }

    private static WatchV1Tuple CommonTuple()
    {
        WatchV1Tuple tuple = new WatchV1Tuple();
        tuple.PolicyId = "pol-default-01";
        tuple.EffectiveRev = 41L;
        tuple.EffectiveHash = "sha256:" + new string('a', 64);
        return tuple;
    }

    private static WatchV1Response Response204()
    {
        WatchV1Response response = new WatchV1Response();
        response.Status = 204;
        response.Path = "/api/policy/watch";
        response.RequestId = "101112131415161718191a1b1c1d1e1f";
        response.Nonce = "202122232425262728292a2b2c2d2e2f";
        response.ClientWatchId = "000102030405060708090a0b0c0d0e0f";
        response.IdentityGeneration = 7L;
        response.ServerTimeUtc = "2026-11-12T00:00:28.000Z";
        response.Tuple = CommonTuple();
        response.ErrorCode = "";
        response.RetryAfterMs = 0L;
        response.Body = new byte[0];
        return response;
    }

    private static WatchV1Response ClockSkew()
    {
        WatchV1Response response = Response204();
        response.Status = 401;
        response.ServerTimeUtc = "2026-11-12T00:00:03.000Z";
        response.Tuple = new WatchV1Tuple();
        response.Tuple.PolicyId = "";
        response.Tuple.EffectiveRev = 0L;
        response.Tuple.EffectiveHash = "";
        response.ErrorCode = "clock_skew";
        response.RetryAfterMs = 1000L;
        response.Body = Bytes("{\"watchVersion\":1,\"requestId\":\"101112131415161718191a1b1c1d1e1f\",\"errorCode\":\"clock_skew\",\"serverTimeUtc\":\"2026-11-12T00:00:03.000Z\",\"retryAfterMs\":1000}");
        return response;
    }

    private static string ExpectedWatchCanonical()
    {
        return "NGREQ1\n" +
            "method=3:GET\n" +
            "path=17:/api/policy/watch\n" +
            "watchVersion=1:1\n" +
            "deviceId=6:PC-001\n" +
            "hostname=6:pc-001\n" +
            "username=0:\n" +
            "sessionId=1:0\n" +
            "logonId=1:0\n" +
            "identityGeneration=1:7\n" +
            "policyId=14:pol-default-01\n" +
            "effectiveRev=2:41\n" +
            "effectiveHash=71:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" +
            "timeoutMs=5:28000\n" +
            "clientWatchId=32:000102030405060708090a0b0c0d0e0f\n" +
            "requestId=32:101112131415161718191a1b1c1d1e1f\n" +
            "requestSeq=1:9\n" +
            "keyId=7:key-001\n" +
            "timestamp=24:2026-11-12T00:00:00.000Z\n" +
            "nonce=32:202122232425262728292a2b2c2d2e2f\n" +
            "bodySha256=64:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n";
    }

    private static string RequestHmac(WatchV1Request request)
    {
        return Hex(Convert.FromBase64String(WatchV1Crypto.HmacBase64(Secret(), WatchV1Canonical.RequestBytes(request))));
    }

    private static string ResponseHmac(WatchV1Response response)
    {
        return Hex(Convert.FromBase64String(WatchV1Crypto.HmacBase64(Secret(), WatchV1Canonical.ResponseBytes(response))));
    }

    private static byte[] Secret()
    {
        return ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    }

    private static byte[] ParseHex(string text)
    {
        byte[] bytes = new byte[text.Length / 2];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = Convert.ToByte(text.Substring(i * 2, 2), 16);
        return bytes;
    }

    private static string Sha256Hex(byte[] bytes)
    {
        using (SHA256 sha = SHA256.Create()) return Hex(sha.ComputeHash(bytes));
    }

    private static string Hex(byte[] bytes)
    {
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }

    private static byte[] Bytes(string text)
    {
        return new UTF8Encoding(false, true).GetBytes(text);
    }

    private static void AssertHex(string expected, string actual)
    {
        Expect(expected == actual, "expected hex " + expected + " but got " + actual);
    }

    private static void AssertBytes(byte[] expected, byte[] actual, string label)
    {
        Expect(expected.Length == actual.Length, label + " length: expected " + expected.Length + " but got " + actual.Length);
        for (int i = 0; i < expected.Length; i++)
            Expect(expected[i] == actual[i], label + " differs at byte " + i);
    }

    private static bool ContainsBytes(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++) if (haystack[i + j] != needle[j]) { match = false; break; }
            if (match) return true;
        }
        return false;
    }

    private static void ExpectReject(Action action, string message)
    {
        try { action(); }
        catch (Exception) { return; }
        throw new Exception(message);
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static int Main(string[] args)
    {
        string suite = "All";
        if (args.Length == 2 && args[0] == "--suite")
            suite = args[1];
        else if (args.Length != 0)
        {
            Console.WriteLine("Usage: WatchV1ClientTests.exe [--suite <name>]");
            return 2;
        }

        List<TestEntry> tests = RegisteredTests();
        List<TestEntry> selected = new List<TestEntry>();
        if (SelectTests(tests, suite, selected) != 0)
        {
            Console.WriteLine("Unknown suite or zero matching tests: " + suite);
            return 2;
        }

        int passed = 0;
        int failed = 0;
        for (int i = 0; i < selected.Count; i++)
        {
            try
            {
                selected[i].Body();
                passed++;
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine("FAIL " + selected[i].Name + ": " + ex.Message);
            }
        }
        Console.WriteLine("WATCH_V1_CLIENT_TESTS=" + passed + " FAILURES=" + failed);
        return failed == 0 ? 0 : 1;
    }
}
