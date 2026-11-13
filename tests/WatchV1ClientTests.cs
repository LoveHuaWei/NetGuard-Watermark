using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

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
        tests.Add(new TestEntry("Identity_SameUserNewLogonAdvancesGeneration", "Identity", Identity_SameUserNewLogonAdvancesGeneration));
        tests.Add(new TestEntry("Identity_UnlockSameIdentityDoesNotAdvance", "Identity", Identity_UnlockSameIdentityDoesNotAdvance));
        tests.Add(new TestEntry("Identity_LogoutUsesEmptyUserAndZeroSession", "Identity", Identity_LogoutUsesEmptyUserAndZeroSession));
        tests.Add(new TestEntry("Identity_RestartPreservesGeneration", "Identity", Identity_RestartPreservesGeneration));
        tests.Add(new TestEntry("Identity_ReinstallCannotLowerServerFence", "Identity", Identity_ReinstallCannotLowerServerFence));
        tests.Add(new TestEntry("Identity_UnresolvedSourceKeepsPersistedIdentityAndGeneration", "Identity", Identity_UnresolvedSourceKeepsPersistedIdentityAndGeneration));
        tests.Add(new TestEntry("Identity_SessionSelectionIsDeterministic", "Identity", Identity_SessionSelectionIsDeterministic));
        tests.Add(new TestEntry("Identity_CodecRoundTripAndRejectsVector", "Identity", Identity_CodecRoundTripAndRejectsVector));
        tests.Add(new TestEntry("Cache_ReadyRoundTripsLfAndTuple", "PolicyCache", Cache_ReadyRoundTripsLfAndTuple));
        tests.Add(new TestEntry("Cache_FirstV1EmptyTupleRebaselinesLegacyRevision", "PolicyCache", Cache_FirstV1EmptyTupleRebaselinesLegacyRevision));
        tests.Add(new TestEntry("Cache_IdentityPendingContainsNoPreviousUserKv", "PolicyCache", Cache_IdentityPendingContainsNoPreviousUserKv));
        tests.Add(new TestEntry("Cache_RevokedUsesSafeBaseline", "PolicyCache", Cache_RevokedUsesSafeBaseline));
        tests.Add(new TestEntry("Cache_EqualLowerAndMismatchedRevisionRules", "PolicyCache", Cache_EqualLowerAndMismatchedRevisionRules));
        tests.Add(new TestEntry("Cache_TamperedHmacIsIgnored", "PolicyCache", Cache_TamperedHmacIsIgnored));
        tests.Add(new TestEntry("Cache_EventLossRecoveredByTwoSecondPoll", "PolicyCache", Cache_EventLossRecoveredByTwoSecondPoll));
        tests.Add(new TestEntry("Cache_StoreReadFailureDoesNotRebaselineOrWrite", "PolicyCache", Cache_StoreReadFailureDoesNotRebaselineOrWrite));
        tests.Add(new TestEntry("Cache_ReadyRejectsStaleIdentityEvenWithHigherRev", "PolicyCache", Cache_ReadyRejectsStaleIdentityEvenWithHigherRev));
        tests.Add(new TestEntry("Transport_Late200204409CannotChangeCurrentRequest", "Transport", Transport_Late200204409CannotChangeCurrentRequest));
        tests.Add(new TestEntry("Transport_NonceAndRequestIdAreFreshPerAttempt", "Transport", Transport_NonceAndRequestIdAreFreshPerAttempt));
        tests.Add(new TestEntry("Transport_Version200UsesVersionSchemaWithoutKvFlat", "Transport", Transport_Version200UsesVersionSchemaWithoutKvFlat));
        tests.Add(new TestEntry("Transport_OnlyCurrentSignedClockSkewCanSupplyTime", "Transport", Transport_OnlyCurrentSignedClockSkewCanSupplyTime));
        tests.Add(new TestEntry("Transport_ThreeSamplesUseMedianAndRejectRollback", "Transport", Transport_ThreeSamplesUseMedianAndRejectRollback));
        tests.Add(new TestEntry("Transport_AbortInvalidatesCallbacks", "Transport", Transport_AbortInvalidatesCallbacks));
        tests.Add(new TestEntry("Transport_RealTimerTimeoutCompletesOnceAndDoesNotFeedTime", "Transport", Transport_RealTimerTimeoutCompletesOnceAndDoesNotFeedTime));
        tests.Add(new TestEntry("Transport_TenThousandOutOfOrderCompletionStorm", "Transport", Transport_TenThousandOutOfOrderCompletionStorm));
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
        string root;
        string suite;
        Expect(ParseArguments(new string[] { "C:\\tmp\\fresh-root", "--suite", "Identity" }, out root, out suite) == 0
            && root == "C:\\tmp\\fresh-root" && suite == "Identity",
            "root before --suite was not accepted as the first non-option argument");
        Expect(ParseArguments(new string[] { "--suite", "Identity", "C:\\tmp\\fresh-root" }, out root, out suite) == 0
            && root == "C:\\tmp\\fresh-root" && suite == "Identity",
            "root after --suite was not accepted as the first non-option argument");
        Expect(ParseArguments(new string[] { "C:\\tmp\\fresh-root" }, out root, out suite) == 0
            && root == "C:\\tmp\\fresh-root" && suite == "All",
            "a bare root must not be treated as the suite name");
        Expect(ParseArguments(new string[] { "C:\\tmp\\fresh-root", "C:\\other-root" }, out root, out suite) == 2,
            "a second root argument was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "--suite" }, out root, out suite) == 2,
            "a --suite without a value was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "--suite", "Identity", "--suite", "Protocol" }, out root, out suite) == 2,
            "a repeated --suite was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "--unknown" }, out root, out suite) == 2,
            "an unknown option was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "" }, out root, out suite) == 2,
            "an empty argument was not rejected with exit code 2");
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

    // ================= Task 7: client identity, session, and logon fencing =================

    private static string _fixtureRoot;

    private static string FixtureDir(string name)
    {
        string dir = Path.Combine(_fixtureRoot, name + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private sealed class FakeIdentitySource : IWatchV1IdentitySource
    {
        private readonly Queue<WatchV1Identity> _script = new Queue<WatchV1Identity>();
        private WatchV1Identity _last;

        internal FakeIdentitySource(params WatchV1Identity[] script)
        {
            for (int i = 0; i < script.Length; i++) _script.Enqueue(script[i]);
        }

        public WatchV1Identity Read()
        {
            if (_script.Count > 0) _last = _script.Dequeue();
            return _last == null ? null : _last.Clone();
        }
    }

    private sealed class FileIdentityStore : IWatchV1IdentityStore
    {
        private readonly string _path;

        internal FileIdentityStore(string dir, string name)
        {
            Directory.CreateDirectory(dir);
            _path = System.IO.Path.Combine(dir, name + ".identity");
        }

        internal string FilePath
        {
            get { return _path; }
        }

        public WatchV1Identity Load()
        {
            try
            {
                if (!File.Exists(_path)) return null;
                return WatchV1IdentityCodec.Decode(File.ReadAllText(_path));
            }
            catch
            {
                return null;
            }
        }

        public void Save(WatchV1Identity identity)
        {
            File.WriteAllText(_path, WatchV1IdentityCodec.Encode(identity));
        }
    }

    /// <summary>
    /// Mirror of the spec 5.1 server fence rule the client must respect: a lower
    /// generation is stale identity and never lowers the recorded high-water.
    /// </summary>
    private sealed class FakeServerFence
    {
        private long _generation;

        internal long Generation
        {
            get { return _generation; }
        }

        internal bool TryAccept(WatchV1Identity identity)
        {
            if (identity.IdentityGeneration < _generation) return false;
            _generation = identity.IdentityGeneration;
            return true;
        }
    }

    private static WatchV1Identity Id(string username, long sessionId, long logonId)
    {
        WatchV1Identity identity = new WatchV1Identity();
        identity.DeviceId = "PC-001";
        identity.Hostname = "pc-001";
        identity.Username = username;
        identity.SessionId = sessionId;
        identity.LogonId = logonId;
        return identity;
    }

    private static void Identity_SameUserNewLogonAdvancesGeneration()
    {
        FakeIdentitySource source = new FakeIdentitySource(
            Id("user-a", 1, 100),
            Id("user-a", 1, 200),
            Id("user-a", 1, 200),
            Id("user-b", 2, 300),
            Id("user-a", 1, 100));
        WatchV1IdentityTracker tracker = new WatchV1IdentityTracker(
            source, new FileIdentityStore(FixtureDir("identity-relogon"), "store"));

        WatchV1Identity before = tracker.ReadCurrent();
        Expect(before.Username == "user-a" && before.SessionId == 1 && before.LogonId == 100,
            "first read did not observe the scripted console identity");
        Expect(before.IdentityGeneration == 1, "the first baseline generation must be 1");

        WatchV1Identity afterRelogon = tracker.ReadCurrent();
        Expect(afterRelogon.LogonId != before.LogonId,
            "a same-session relogon did not change the logonId");
        Expect(afterRelogon.Username == "user-a" && afterRelogon.SessionId == 1 && afterRelogon.LogonId == 200,
            "a reused sessionId must keep distinguishing the new logon by logonId");
        Expect(afterRelogon.IdentityGeneration == before.IdentityGeneration + 1,
            "a same-sessionId reuse with a new logonId did not advance the identity generation");

        WatchV1Identity afterUnlock = tracker.ReadCurrent();
        Expect(afterUnlock.IdentityGeneration == afterRelogon.IdentityGeneration,
            "an unlock of the same identity advanced the identity generation");
        Expect(afterUnlock.LogonId == afterRelogon.LogonId,
            "an unlock of the same identity changed the logonId");

        WatchV1Identity afterRdpConnect = tracker.ReadCurrent();
        Expect(afterRdpConnect.Username == "user-b" && afterRdpConnect.SessionId == 2
            && afterRdpConnect.IdentityGeneration == afterRelogon.IdentityGeneration + 1,
            "an RDP connect switching the active console user did not advance the identity generation");

        WatchV1Identity afterRdpDisconnect = tracker.ReadCurrent();
        Expect(afterRdpDisconnect.Username == "user-a" && afterRdpDisconnect.SessionId == 1
            && afterRdpDisconnect.LogonId == 100
            && afterRdpDisconnect.IdentityGeneration == afterRdpConnect.IdentityGeneration + 1,
            "an RDP disconnect back to the previous console logon did not advance the identity generation");
        Expect(tracker.ReadCurrent().IdentityGeneration == afterRdpDisconnect.IdentityGeneration,
            "an unchanged identity advanced the identity generation");
        Console.WriteLine("PASS Identity_SameUserNewLogonAdvancesGeneration");
    }

    private static void Identity_UnlockSameIdentityDoesNotAdvance()
    {
        WatchV1Identity sloppyCase = Id("User-A ", 1, 100);
        WatchV1Identity rdpReconnect = Id("user-a", 1, 100);
        WatchV1Identity hostCase = Id("user-a", 1, 100);
        hostCase.Hostname = "PC-001";
        WatchV1Identity repeated = Id("user-a", 1, 100);
        FakeIdentitySource source = new FakeIdentitySource(sloppyCase, rdpReconnect, hostCase, repeated);
        WatchV1IdentityTracker tracker = new WatchV1IdentityTracker(
            source, new FileIdentityStore(FixtureDir("identity-unlock"), "store"));

        WatchV1Identity first = tracker.ReadCurrent();
        Expect(first.Username == "user-a" && first.Hostname == "pc-001" && first.IdentityGeneration == 1,
            "the identity was not normalized to the case-folded trimmed form");

        WatchV1Identity afterRdpReconnect = tracker.ReadCurrent();
        Expect(afterRdpReconnect.IdentityGeneration == first.IdentityGeneration,
            "an RDP reconnect of the same logon advanced the identity generation");
        WatchV1Identity afterHostCase = tracker.ReadCurrent();
        Expect(afterHostCase.IdentityGeneration == first.IdentityGeneration && afterHostCase.Hostname == "pc-001",
            "a hostname that differs only by case folded to a different identity");
        WatchV1Identity afterRepeat = tracker.ReadCurrent();
        Expect(afterRepeat.IdentityGeneration == first.IdentityGeneration,
            "an unchanged device/hostname/user/session/logon advanced the identity generation");
        Console.WriteLine("PASS Identity_UnlockSameIdentityDoesNotAdvance");
    }

    private static void Identity_LogoutUsesEmptyUserAndZeroSession()
    {
        WatchV1Identity straySession = Id("", 5, 555);
        FakeIdentitySource source = new FakeIdentitySource(
            Id("user-a", 1, 100),
            Id("", 0, 0),
            straySession,
            Id("user-b", 2, 300));
        WatchV1IdentityTracker tracker = new WatchV1IdentityTracker(
            source, new FileIdentityStore(FixtureDir("identity-logout"), "store"));

        WatchV1Identity logon = tracker.ReadCurrent();
        Expect(logon.Username == "user-a" && logon.IdentityGeneration == 1,
            "the scripted logon did not establish generation 1");

        WatchV1Identity logout = tracker.ReadCurrent();
        Expect(logout.IdentityGeneration == logon.IdentityGeneration + 1,
            "a logout to no active user did not advance the identity generation");
        Expect(logout.Username.Length == 0 && logout.SessionId == 0 && logout.LogonId == 0,
            "no active user must read as an empty username with sessionId and logonId 0");

        WatchV1Identity stillOut = tracker.ReadCurrent();
        Expect(stillOut.IdentityGeneration == logout.IdentityGeneration
            && stillOut.Username.Length == 0 && stillOut.SessionId == 0 && stillOut.LogonId == 0,
            "a stray session id without a username was not canonicalized to the no-active-user identity");

        WatchV1Identity relogon = tracker.ReadCurrent();
        Expect(relogon.Username == "user-b" && relogon.IdentityGeneration == logout.IdentityGeneration + 1,
            "a logon after logout did not advance the identity generation");
        Console.WriteLine("PASS Identity_LogoutUsesEmptyUserAndZeroSession");
    }

    private static void Identity_RestartPreservesGeneration()
    {
        string dir = FixtureDir("identity-restart");
        FileIdentityStore store = new FileIdentityStore(dir, "durable");
        WatchV1IdentityTracker first = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-a", 1, 100), Id("user-b", 2, 200)), store);
        WatchV1Identity a = first.ReadCurrent();
        WatchV1Identity b = first.ReadCurrent();
        Expect(a.IdentityGeneration == 1 && b.IdentityGeneration == 2,
            "the scripted identity changes did not advance 1 then 2");

        WatchV1IdentityTracker restarted = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-b", 2, 200)), new FileIdentityStore(dir, "durable"));
        WatchV1Identity afterRestart = restarted.ReadCurrent();
        Expect(afterRestart.IdentityGeneration == b.IdentityGeneration,
            "a process restart with an unchanged identity advanced the identity generation");
        Expect(afterRestart.Username == "user-b" && afterRestart.LogonId == 200,
            "a process restart did not restore the persisted identity");
        Expect(restarted.ReadCurrent().IdentityGeneration == afterRestart.IdentityGeneration,
            "a repeated read after restart advanced the identity generation");

        WatchV1IdentityTracker changed = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-a", 1, 400)), new FileIdentityStore(dir, "durable"));
        WatchV1Identity afterChange = changed.ReadCurrent();
        Expect(afterChange.IdentityGeneration == afterRestart.IdentityGeneration + 1,
            "an identity change after restart did not continue from the persisted high-water");

        WatchV1IdentityTracker loggedOut = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("", 0, 0), Id("", 0, 0)), new FileIdentityStore(dir, "durable"));
        WatchV1Identity pending = loggedOut.ReadCurrent();
        WatchV1Identity pendingRestart = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("", 0, 0)), new FileIdentityStore(dir, "durable")).ReadCurrent();
        Expect(pending.IdentityGeneration == afterChange.IdentityGeneration + 1
            && pending.Username.Length == 0 && pending.SessionId == 0 && pending.LogonId == 0,
            "the no-active-user identity did not advance or persist");
        Expect(pendingRestart.IdentityGeneration == pending.IdentityGeneration,
            "a restart while logged out advanced the identity generation");
        Console.WriteLine("PASS Identity_RestartPreservesGeneration");
    }

    private static void Identity_ReinstallCannotLowerServerFence()
    {
        FakeServerFence fence = new FakeServerFence();
        FileIdentityStore firstStore = new FileIdentityStore(FixtureDir("identity-reinstall"), "store");
        WatchV1IdentityTracker installed = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-a", 1, 100), Id("user-b", 2, 200)), firstStore);

        WatchV1Identity first = installed.ReadCurrent();
        Expect(fence.TryAccept(first), "the server fence rejected the first baseline");
        WatchV1Identity second = installed.ReadCurrent();
        Expect(fence.TryAccept(second), "the server fence rejected a legal identity change");
        Expect(fence.Generation == 2, "the server fence did not follow the accepted generations");

        FileIdentityStore reinstalledStore = new FileIdentityStore(FixtureDir("identity-reinstall"), "fresh");
        WatchV1IdentityTracker reinstalled = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-b", 2, 200)), reinstalledStore);
        WatchV1Identity lost = reinstalled.ReadCurrent();
        Expect(lost.NeedsProvisioning,
            "a lost high-water was silently reset instead of entering NeedsProvisioning");
        Expect(lost.IdentityGeneration == 1,
            "a reinstall must not keep claiming the previous local generation");
        Expect(!fence.TryAccept(lost),
            "a reinstalled generation-1 identity lowered the server fence");
        Expect(fence.Generation == 2,
            "the server fence high-water was lowered by the reinstall");

        WatchV1Identity reregistered = Id("user-b", 2, 200);
        reregistered.IdentityGeneration = 3;
        reregistered.Provisioned = true;
        reinstalledStore.Save(reregistered);
        WatchV1Identity restored = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-b", 2, 200)), reinstalledStore).ReadCurrent();
        Expect(!restored.NeedsProvisioning && restored.IdentityGeneration == 3,
            "a safe re-registration did not restore a provisioned baseline above the server fence");
        Expect(fence.TryAccept(restored),
            "the server fence rejected the higher re-registered generation");
        Expect(fence.Generation == 3, "the server fence did not follow the re-registered generation");
        Console.WriteLine("PASS Identity_ReinstallCannotLowerServerFence");
    }

    private static void Identity_UnresolvedSourceKeepsPersistedIdentityAndGeneration()
    {
        FileIdentityStore store = new FileIdentityStore(FixtureDir("identity-unresolved"), "store");
        FakeIdentitySource source = new FakeIdentitySource(
            Id("user-a", 1, 100),
            null,
            null,
            Id("", 0, 0));
        WatchV1IdentityTracker tracker = new WatchV1IdentityTracker(source, store);

        WatchV1Identity before = tracker.ReadCurrent();
        Expect(before.Username == "user-a" && before.SessionId == 1 && before.LogonId == 100
            && before.IdentityGeneration == 1,
            "the resolved baseline was not established at generation 1");

        string recordBefore = File.ReadAllText(store.FilePath);
        WatchV1Identity unresolved = tracker.ReadCurrent();
        Expect(unresolved.Username == "user-a" && unresolved.SessionId == 1 && unresolved.LogonId == 100,
            "an unresolved source replaced the persisted identity with a faked logout");
        Expect(unresolved.IdentityGeneration == before.IdentityGeneration,
            "an unresolved source advanced the identity generation");
        string recordAfterUnresolved = File.ReadAllText(store.FilePath);
        Expect(recordAfterUnresolved == recordBefore,
            "an unresolved source changed the persisted identity record");

        WatchV1Identity stillUnresolved = tracker.ReadCurrent();
        Expect(stillUnresolved.Username == "user-a" && stillUnresolved.IdentityGeneration == before.IdentityGeneration,
            "a repeated unresolved source did not keep the persisted identity and generation");

        WatchV1Identity logout = tracker.ReadCurrent();
        Expect(logout.Username.Length == 0 && logout.SessionId == 0 && logout.LogonId == 0,
            "the determined no-active-user identity was not reported as the fixed empty triple");
        Expect(logout.IdentityGeneration == before.IdentityGeneration + 1,
            "a determined logout after the unresolved window did not advance exactly once");
        Expect(tracker.ReadCurrent().IdentityGeneration == logout.IdentityGeneration,
            "a repeated determined no-active-user state advanced the generation again");

        FileIdentityStore freshStore = new FileIdentityStore(FixtureDir("identity-unresolved"), "fresh");
        WatchV1Identity unresolvedSeed = null;
        WatchV1IdentityTracker freshTracker =
            new WatchV1IdentityTracker(new FakeIdentitySource(unresolvedSeed), freshStore);
        WatchV1Identity pending = freshTracker.ReadCurrent();
        Expect(pending.NeedsProvisioning,
            "an unresolved source without a persisted baseline did not read as NeedsProvisioning");
        Expect(pending.IdentityGeneration == 0,
            "an unresolved NeedsProvisioning state claimed a fencing generation");
        Expect(freshStore.Load() == null,
            "an unresolved source without a baseline persisted a fabricated identity");
        Console.WriteLine("PASS Identity_UnresolvedSourceKeepsPersistedIdentityAndGeneration");
    }

    private static void Identity_SessionSelectionIsDeterministic()
    {
        int[] activeStates = new int[] { 0, 0, 0 };
        int[][] consoleActiveOrders = new int[][]
        {
            new int[] { 2, 1, 5 },
            new int[] { 5, 2, 1 },
            new int[] { 1, 5, 2 }
        };
        for (int i = 0; i < consoleActiveOrders.Length; i++)
        {
            Expect(WatchV1SessionSelection.SelectActiveSession(consoleActiveOrders[i], activeStates, 1) == 1,
                "the active console session must win regardless of enumeration order");
        }

        int[][] rdpActiveOrders = new int[][]
        {
            new int[] { 4, 2, 7 },
            new int[] { 7, 4, 2 },
            new int[] { 2, 7, 4 }
        };
        for (int i = 0; i < rdpActiveOrders.Length; i++)
        {
            Expect(WatchV1SessionSelection.SelectActiveSession(rdpActiveOrders[i], activeStates, 1) == 2,
                "the smallest active sessionId must win when the console session is not active");
        }

        int[] mixedIds = new int[] { 1, 3, 9 };
        int[] mixedStates = new int[] { 4, 0, 0 };   // console disconnected, 3 and 9 active
        Expect(WatchV1SessionSelection.SelectActiveSession(mixedIds, mixedStates, 1) == 3,
            "only active sessions participate in the selection");
        int[] noneActiveIds = new int[] { 1, 2 };
        int[] noneActiveStates = new int[] { 1, 4 };
        Expect(WatchV1SessionSelection.SelectActiveSession(noneActiveIds, noneActiveStates, 1) == -1,
            "a session set with no active session must select none");
        Expect(WatchV1SessionSelection.SelectActiveSession(new int[0], new int[0], 1) == -1,
            "an empty enumerated session set must select none");
        Expect(WatchV1SessionSelection.SelectActiveSession(rdpActiveOrders[0], activeStates, -1) == 2,
            "a missing console session id must not break the smallest-active selection");
        Console.WriteLine("PASS Identity_SessionSelectionIsDeterministic");
    }

    private static void Identity_CodecRoundTripAndRejectsVector()
    {
        WatchV1Identity identity = new WatchV1Identity();
        identity.DeviceId = "PC-001";
        identity.Hostname = "pc-001";
        identity.Username = "user-a";
        identity.SessionId = 3;
        identity.LogonId = 9999999999L;
        identity.IdentityGeneration = 7;
        identity.Provisioned = true;
        WatchV1Identity decoded = WatchV1IdentityCodec.Decode(WatchV1IdentityCodec.Encode(identity));
        Expect(decoded != null && decoded.DeviceId == "PC-001" && decoded.Hostname == "pc-001"
            && decoded.Username == "user-a" && decoded.SessionId == 3 && decoded.LogonId == 9999999999L
            && decoded.IdentityGeneration == 7 && decoded.Provisioned && !decoded.NeedsProvisioning,
            "the encode/decode round trip lost a field");

        WatchV1Identity awkward = new WatchV1Identity();
        awkward.DeviceId = "|:5";
        awkward.Hostname = "";
        awkward.Username = "e\u0301=:\n\u96ea";
        awkward.SessionId = 0;
        awkward.LogonId = 0;
        awkward.IdentityGeneration = 1;
        WatchV1Identity awkwardDecoded = WatchV1IdentityCodec.Decode(WatchV1IdentityCodec.Encode(awkward));
        Expect(awkwardDecoded != null && awkwardDecoded.DeviceId == "|:5" && awkwardDecoded.Hostname.Length == 0
            && awkwardDecoded.Username == "e\u0301=:\n\u96ea" && awkwardDecoded.SessionId == 0 && awkwardDecoded.LogonId == 0,
            "length-prefixed fields did not survive the round trip with separators and empty strings");

        Expect(WatchV1IdentityCodec.Encode(identity).StartsWith("NGID1|", StringComparison.Ordinal),
            "the record prefix changed");

        ExpectReject(delegate { WatchV1IdentityCodec.Encode(null); }, "Encode accepted a null identity");
        WatchV1Identity zeroGeneration = new WatchV1Identity();
        zeroGeneration.IdentityGeneration = 0;
        ExpectReject(delegate { WatchV1IdentityCodec.Encode(zeroGeneration); }, "Encode accepted generation 0");
        WatchV1Identity negativeSession = new WatchV1Identity();
        negativeSession.IdentityGeneration = 1;
        negativeSession.SessionId = -1;
        ExpectReject(delegate { WatchV1IdentityCodec.Encode(negativeSession); }, "Encode accepted a negative sessionId");

        string good = "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100";
        Expect(WatchV1IdentityCodec.Decode(good) != null, "the known-good vector was rejected");
        string[] bad = new string[]
        {
            null,
            "",
            "NGID2|1|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",          // bad prefix
            "NGID1|01|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",        // leading zero generation
            "NGID1|-1|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",        // signed generation
            "NGID1|9999999999999999999|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",  // 19 digits overflow
            "NGID1|19999999999999999999|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",  // 20 digits
            "NGID1|0|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",         // generation 0 record
            "NGID1|1|2|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",         // non-canonical provisioned flag
            "NGID1|1|01|D6:PC-001|H6:pc-001|U6:user-a|S1|L100",        // multi-char provisioned flag
            "NGID1|1|0|X6:PC-001|H6:pc-001|U6:user-a|S1|L100",         // wrong device tag
            "NGID1|1|0|D6:PC-001|T6:pc-001|U6:user-a|S1|L100",         // wrong hostname tag
            "NGID1|1|0|D6:PC-001|H6:pc-001|V6:user-a|S1|L100",         // wrong username tag
            "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|T1|L100",         // wrong session tag
            "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|S1|K100",         // wrong logon tag
            "NGID1|1|0|D99:PC-001|H6:pc-001|U6:user-a|S1|L100",        // device length out of bounds
            "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|S-1|L100",         // signed session
            "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|S9999999999999999999|L100",  // session overflow
            "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|S1|L-100",        // signed logon
            good + "X",                                                // trailing garbage
            "NGID1|1|0|D6:PC-001|H6:pc-001|U6:user-a|S1"               // truncated record
        };
        for (int i = 0; i < bad.Length; i++)
        {
            Expect(WatchV1IdentityCodec.Decode(bad[i]) == null,
                "a malformed record vector was accepted: " + (bad[i] == null ? "(null)" : bad[i]));
        }

        FileIdentityStore corruptStore = new FileIdentityStore(FixtureDir("identity-codec"), "corrupt");
        File.WriteAllText(corruptStore.FilePath, "not a NGID1 record at all");
        WatchV1Identity corrupt = new WatchV1IdentityTracker(
            new FakeIdentitySource(Id("user-a", 1, 100)), corruptStore).ReadCurrent();
        Expect(corrupt.NeedsProvisioning && corrupt.IdentityGeneration == 1,
            "a corrupted record was silently reset with fencing authority instead of NeedsProvisioning");
        Console.WriteLine("PASS Identity_CodecRoundTripAndRejectsVector");
    }

    // ================= Task 8: signed HKLM cache, SafeBaseline, and local event =================

    /// <summary>
    /// File-backed policy cache store fixture. The real store is the single
    /// HKLM value (service-only); the tests never write HKLM.
    /// </summary>
    private sealed class FilePolicyCacheStore : IWatchV1PolicyCacheStore
    {
        private readonly string _path;
        private readonly UTF8Encoding _utf8 = new UTF8Encoding(false);
        internal int Saves;
        internal int Loads;
        internal bool ThrowOnLoad;

        internal FilePolicyCacheStore(string dir)
        {
            Directory.CreateDirectory(dir);
            _path = Path.Combine(dir, "policy-cache.txt");
        }

        public string Load()
        {
            // Fix I2: null only means "the file genuinely does not exist"; read
            // failures PROPAGATE (the same contract as the production store).
            Loads++;
            if (ThrowOnLoad) throw new IOException("simulated HKLM policy cache read failure");
            return File.Exists(_path) ? File.ReadAllText(_path, _utf8) : null;
        }

        public void Save(string wire)
        {
            Saves++;
            File.WriteAllText(_path, wire, _utf8);
        }
    }

    /// <summary>
    /// The LOCAL cache HMAC key for the fixtures. Deliberately NOT the
    /// network device secret Secret(): the local cache never signs or
    /// verifies with a network credential (spec 11.4 key/domain separation).
    /// </summary>
    private static byte[] LocalPolicyKey()
    {
        return ParseHex("2e7c3a90ff0d4f8ea1b6d94c5f02a83155c0e97f6bd94e1d3b8a70c24d11ee36");
    }

    /// <summary>
    /// The legacy v2.16 service-side HMAC shape (HMAC-SHA256 over the UTF-8
    /// bytes, lowercase hex) used to seed legacy wires and to verify the new
    /// wires through the OLD v2.15 consumer verification code path.
    /// </summary>
    private static string LegacyHmac(string body)
    {
        using (HMACSHA256 h = new HMACSHA256(LocalPolicyKey()))
            return Hex(h.ComputeHash(new UTF8Encoding(false).GetBytes(body == null ? "" : body)));
    }

    /// <summary>
    /// The OLD v2.15 consumer verification shape (Guard/Overlay
    /// IsPolicyTextTrusted): last "#hmac=" line, 64 hex chars, HMAC-SHA256
    /// over everything before it - plus the new fixed-LF requirement.
    /// </summary>
    private static bool VerifyHmacAndLf(string wire)
    {
        if (string.IsNullOrEmpty(wire)) return false;
        if (wire.IndexOf('\r') >= 0) return false;
        int idx = wire.LastIndexOf("#hmac=", StringComparison.Ordinal);
        if (idx < 0) return false;
        string mac = wire.Substring(idx + 6).Trim();
        if (mac.Length != 64) return false;
        string calc = LegacyHmac(wire.Substring(0, idx));
        return calc.Length == 64 && calc == mac;
    }

    private static bool LastLineMatches(string wire, string pattern)
    {
        int idx = wire.LastIndexOf('\n');
        string last = idx < 0 ? wire : wire.Substring(idx + 1);
        return Regex.IsMatch(last, pattern);
    }

    /// <summary>
    /// A faithful mini OLD consumer (Guard/Overlay ApplyPolicyKeyValueLines):
    /// \r\n -> \n split, skip #/; and short lines, lowercase key, trimmed value.
    /// </summary>
    private static Dictionary<string, string> LegacyParseLines(string text)
    {
        Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] lines = text.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.Length < 3 || trimmed.StartsWith("#") || trimmed.StartsWith(";")) continue;
            int eq = trimmed.IndexOf('=');
            if (eq <= 0) continue;
            values[trimmed.Substring(0, eq).Trim().ToLower(CultureInfo.InvariantCulture)] = trimmed.Substring(eq + 1).Trim();
        }
        return values;
    }

    private static WatchV1Identity CacheId(string username, long sessionId, long logonId, long generation)
    {
        WatchV1Identity identity = Id(username, sessionId, logonId);
        identity.IdentityGeneration = generation;
        return identity;
    }

    private static string ShaHex(char c)
    {
        return "sha256:" + new string(c, 64);
    }

    /// <summary>
    /// A ready business KV in the exact server 200 projection shape (CRLF on
    /// Windows, effective_* tail lines) with the smart watermark fields the
    /// old Overlay consumes.
    /// </summary>
    private static string BuildReadyKv(string dept, string policyId, long rev, string hash)
    {
        return
            "# NetGuard server policy (v3.0) - persisted by SYSTEM service into HKLM\r\n" +
            "template={username} | {dept} | {ip} | {time}\r\n" +
            "dept=" + dept + "\r\n" +
            "watermark_enabled=1\r\n" +
            "font_family=\u5fae\u8f6f\u96c5\u9ed1\r\n" +
            "wm_outline=1\r\n" +
            "wm_outline_width=1\r\n" +
            "wm_outline_alpha=160\r\n" +
            "wm_outline_color_rgb=255,0,0\r\n" +
            "screenshot_policy=audit\r\n" +
            "shot_vault=on\r\n" +
            "policy_rev=" + rev.ToString(CultureInfo.InvariantCulture) + "\r\n" +
            "policy_hash=fnv:" + rev.ToString(CultureInfo.InvariantCulture) + "\r\n" +
            "effective_policy_id=" + policyId + "\r\n" +
            "effective_rev=" + rev.ToString(CultureInfo.InvariantCulture) + "\r\n" +
            "effective_hash=" + hash + "\r\n";
    }

    /// <summary>
    /// The LEGACY v3.0 wire exactly as today's service writes it (CRLF KV +
    /// one trailing "#hmac=" line signed with the local key derivation).
    /// </summary>
    private static string BuildLegacyKv(long rev)
    {
        return
            "watermark_enabled=1\r\n" +
            "dept=\u7528\u6237A\r\n" +
            "screenshot_policy=audit\r\n" +
            "template={username} | {dept} | {ip} | {time}\r\n" +
            "policy_rev=" + rev.ToString(CultureInfo.InvariantCulture) + "\r\n" +
            "policy_hash=fnv:" + rev.ToString(CultureInfo.InvariantCulture) + "\r\n";
    }

    private const string TestEventSddl =
        "D:(A;;0x1F0003;;;SY)(A;;0x1F0003;;;BA)(A;;0x1F0003;;;IU)(A;;0x1F0003;;;S-1-5-14)";

    private static void Cache_ReadyRoundTripsLfAndTuple()
    {
        string dir = FixtureDir("cache-ready");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('a');
        string kv = BuildReadyKv("\u90e8\u95e8A", "pol-target-42", 4242, hashA);

        Expect(writer.WriteReady("pol-target-42", 4242, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the first ready write was rejected");

        string wire = store.Load();
        Expect(!string.IsNullOrEmpty(wire), "the ready wire was not persisted");
        Expect(!wire.Contains("\r"), "the ready wire contains a CR (fixed LF violated)");
        Expect(LastLineMatches(wire, "^#hmac=[0-9a-f]{64}$"),
            "the ready wire does not end in a lowercase 64-hex #hmac= line");
        Expect(VerifyHmacAndLf(wire), "the OLD v2.15 verifier shape cannot verify the new ready wire");

        WatchV1CacheSnapshot snap = reader.ReadVerified();
        Expect(snap != null, "the verified read failed on a freshly written ready wire");
        Expect(snap.State == WatchV1CacheState.Ready, "the ready state did not round-trip");
        Expect(snap.PolicyId == "pol-target-42" && snap.EffectiveRev == 4242 && snap.EffectiveHash == hashA,
            "the ready tuple did not round-trip");
        Expect(snap.IdentityHash == WatchV1PolicyCacheIdentity.Hash(userA, "10.1.2.3"),
            "the identity hash did not round-trip");
        Expect(snap.IdentityGeneration == 7 && snap.CacheSeq == 1 && snap.HighWaterRev == 4242 && snap.Source == "watch",
            "the ready metadata did not round-trip");
        Expect(snap.Kv == kv.Replace("\r\n", "\n"),
            "the ready business KV did not round-trip LF-normalized");

        // old consumers keep reading the smart fields through the new wire
        Dictionary<string, string> legacy = LegacyParseLines(wire);
        Expect(legacy["wm_outline_color_rgb"] == "255,0,0", "the old parser lost wm_outline_color_rgb");
        Expect(legacy["font_family"] == "\u5fae\u8f6f\u96c5\u9ed1", "the old parser lost the Unicode font family");
        Expect(legacy["watermark_enabled"] == "1" && legacy["screenshot_policy"] == "audit",
            "the old parser lost the policy fields");
        // the identity hash covers the endpoint: a different endpoint hashes differently
        Expect(snap.IdentityHash != WatchV1PolicyCacheIdentity.Hash(userA, "10.9.9.9"),
            "the endpoint is not covered by the identity hash");

        // a true duplicate write is Unchanged and never touches cacheSeq or the wire
        Expect(writer.WriteReady("pol-target-42", 4242, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Unchanged,
            "a true duplicate ready write was not idempotently ignored");
        Expect(reader.ReadVerified().CacheSeq == 1, "a duplicate ready write bumped cacheSeq");
        Expect(store.Saves == 1, "a duplicate ready write rewrote the wire");
        Console.WriteLine("PASS Cache_ReadyRoundTripsLfAndTuple");
    }

    private static void Cache_FirstV1EmptyTupleRebaselinesLegacyRevision()
    {
        string dir = FixtureDir("cache-rebaseline");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());

        // the LEGACY cache exactly as today's v3.0 service writes it, with the
        // legacy int32 rev numerically EQUAL to the server migration R.
        string legacyKv = BuildLegacyKv(4242);
        store.Save(legacyKv + "#hmac=" + LegacyHmac(legacyKv));
        Expect(reader.ReadVerified() == null,
            "a legacy wire with no watch metadata verified as a v1 cache");

        // the first v1 200 (empty applied tuple, watchHighWaterRev=0) is
        // accepted even though its rev numerically equals the legacy rev -
        // the legacy FNV rev never enters the comparison.
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('b');
        string kv = BuildReadyKv("\u90e8\u95e8A", "pol-default-01", 4242, hashA);
        Expect(writer.WriteReady("pol-default-01", 4242, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the first v1 ready write was rejected although rev == legacy rev");
        WatchV1CacheSnapshot snap = reader.ReadVerified();
        Expect(snap != null && snap.State == WatchV1CacheState.Ready && snap.EffectiveRev == 4242
            && snap.HighWaterRev == 4242 && snap.CacheSeq == 1,
            "the rebaselined cache did not establish the v1 high-water");

        // a lower rev is rejected from now on and never overwrites the wire
        Expect(writer.WriteReady("pol-default-01", 4241, ShaHex('c'), kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a lower rev after the rebaseline was not rejected");
        WatchV1CacheSnapshot kept = reader.ReadVerified();
        Expect(kept.EffectiveRev == 4242 && kept.HighWaterRev == 4242 && kept.CacheSeq == 1,
            "a rejected lower rev overwrote the ready wire");
        Console.WriteLine("PASS Cache_FirstV1EmptyTupleRebaselinesLegacyRevision");
    }

    private static void Cache_IdentityPendingContainsNoPreviousUserKv()
    {
        string dir = FixtureDir("cache-pending");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('a');
        // the previous user also carries a CUSTOM badge corner, badge text and
        // emp_id - the SafeBaseline must RESET all of them, old merge semantics
        // must retain none
        string kvA = BuildReadyKv("\u7edd\u5bc6\u90e8\u95e8A", "pol-target-42", 4242, hashA)
            + "badge_pos_x=300\r\n"
            + "badge_pos_y=200\r\n"
            + "badge_text=custom-badge-A\r\n"
            + "emp_id=EMP-A-001\r\n";
        Expect(writer.WriteReady("pol-target-42", 4242, hashA, kvA, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the user-A ready write failed");

        // identity switch: user B takes the console -> identity-pending SafeBaseline
        WatchV1Identity userB = CacheId("user-b", 2, 200, 8);
        Expect(writer.WriteIdentityPending(userB, "10.1.2.3") == WatchV1CacheWriteResult.Written,
            "the identity-pending write failed");

        string pendingWire = store.Load();
        Expect(!pendingWire.Contains("\r"), "the pending wire contains a CR (fixed LF violated)");
        Expect(LastLineMatches(pendingWire, "^#hmac=[0-9a-f]{64}$"),
            "the pending wire does not end in a lowercase 64-hex #hmac= line");
        Expect(VerifyHmacAndLf(pendingWire), "the OLD verifier shape cannot verify the pending wire");

        WatchV1CacheSnapshot pending = reader.ReadVerified();
        Expect(pending != null && pending.State == WatchV1CacheState.IdentityPending,
            "the pending state did not round-trip");
        string pendingKv = pending.Kv;
        string previousUserSecretSetting = "dept=\u7edd\u5bc6\u90e8\u95e8A";
        Expect(!pendingKv.Contains(previousUserSecretSetting),
            "the pending KV leaked the previous user's setting");
        Expect(pendingKv.Contains("screenshot_policy=block\n"),
            "the pending KV does not force screenshot block");
        Expect(pendingKv.Contains("policy_rev=0\n"),
            "the pending KV does not carry policy_rev=0");
        Expect(pendingKv.Contains("policy_id=" + WatchV1SafeBaseline.PolicyId + "\n"),
            "the pending KV does not carry the safe-baseline policy id");
        Expect(pendingKv == WatchV1SafeBaseline.KvText,
            "the pending KV is not the exact fixed SafeBaseline");
        Expect(pending.PolicyId == WatchV1SafeBaseline.PolicyId && pending.EffectiveRev == 0 && pending.EffectiveHash.Length == 0,
            "the pending metadata tuple is not the empty safe-baseline tuple");
        Expect(pending.IdentityGeneration == 8 && pending.IdentityHash == WatchV1PolicyCacheIdentity.Hash(userB, "10.1.2.3"),
            "the pending identity did not round-trip");
        Expect(pending.HighWaterRev == 4242,
            "identity-pending cleared the watch high-water");
        Expect(pending.CacheSeq == 2,
            "identity-pending did not bump cacheSeq exactly once");
        Expect(pending.Source == "safe-baseline", "the pending source is not safe-baseline");

        // old Guard/Overlay still get a complete, safe, legacy-readable policy
        Dictionary<string, string> legacy = LegacyParseLines(pendingWire);
        Expect(legacy["watermark_enabled"] == "1", "the old parser does not see the forced-on watermark");
        Expect(legacy["screenshot_policy"] == "block", "the old parser does not see the block policy");
        Expect(legacy["shot_vault"] == "on", "the old parser does not see the vault on");
        Expect(!pendingWire.Contains(previousUserSecretSetting),
            "the whole pending wire leaked the previous user's setting");
        // Fix I1: the custom badge corner/text and the previous user's emp_id
        // are RESET by the fixed SafeBaseline - old merge semantics retains none
        Expect(pendingKv.Contains("badge_pos_x=1000\n"),
            "the pending KV did not reset the custom badge corner x");
        Expect(pendingKv.Contains("badge_pos_y=0\n"),
            "the pending KV did not reset the custom badge corner y");
        Expect(pendingKv.Contains("emp_id=\n"),
            "the pending KV did not reset the previous user's emp_id");
        Expect(legacy["badge_pos_x"] == "1000" && legacy["badge_pos_y"] == "0",
            "the old consumer retains the previous user's custom badge corner");
        Expect(legacy["emp_id"].Length == 0,
            "the old consumer retains the previous user's emp_id");
        Expect(legacy["badge_text"] == LegacyParseLines(WatchV1SafeBaseline.KvText)["badge_text"],
            "the old consumer retains the previous user's custom badge text");
        Expect(!pendingWire.Contains("custom-badge-A") && !pendingWire.Contains("EMP-A-001")
            && !pendingWire.Contains("badge_pos_x=300"),
            "the pending wire leaked the previous user's custom badge/emp_id");

        // a repeated pending write for the SAME identity/generation is Unchanged
        Expect(writer.WriteIdentityPending(userB, "10.1.2.3") == WatchV1CacheWriteResult.Unchanged,
            "a repeated identity-pending write was not idempotently ignored");
        Expect(reader.ReadVerified().CacheSeq == 2, "a repeated identity-pending write bumped cacheSeq");
        Console.WriteLine("PASS Cache_IdentityPendingContainsNoPreviousUserKv");
    }

    private static void Cache_RevokedUsesSafeBaseline()
    {
        string dir = FixtureDir("cache-revoked");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('a');
        string kvA = BuildReadyKv("\u7edd\u5bc6\u90e8\u95e8A", "pol-target-42", 4242, hashA)
            + "badge_pos_x=300\r\n"
            + "badge_pos_y=200\r\n"
            + "badge_text=custom-badge-A\r\n"
            + "emp_id=EMP-A-001\r\n";
        Expect(writer.WriteReady("pol-target-42", 4242, hashA, kvA, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the ready write before revocation failed");

        Expect(writer.WriteRevoked(userA, "10.1.2.3") == WatchV1CacheWriteResult.Written,
            "the revoked write failed");
        WatchV1CacheSnapshot revoked = reader.ReadVerified();
        Expect(revoked != null && revoked.State == WatchV1CacheState.Revoked,
            "the revoked state did not round-trip");
        Expect(revoked.PolicyId == WatchV1SafeBaseline.PolicyId && revoked.EffectiveRev == 0 && revoked.EffectiveHash.Length == 0,
            "the revoked tuple is not the empty safe-baseline tuple");
        Expect(revoked.Kv == WatchV1SafeBaseline.KvText,
            "the revoked KV is not the exact fixed SafeBaseline");
        Expect(revoked.HighWaterRev == 4242, "revoked cleared the watch high-water");
        Expect(revoked.CacheSeq == 2 && revoked.Source == "safe-baseline", "the revoked metadata is wrong");
        string revokedWire = store.Load();
        Expect(!revokedWire.Contains("\u7edd\u5bc6\u90e8\u95e8A"), "the revoked wire leaked the previous user's setting");
        Expect(VerifyHmacAndLf(revokedWire), "the revoked wire is not old-verifier compatible");
        // Fix I1: the custom badge corner/text and the previous user's emp_id
        // are RESET by the fixed revoked SafeBaseline as well
        Dictionary<string, string> revokedLegacy = LegacyParseLines(revokedWire);
        Expect(revokedLegacy["badge_pos_x"] == "1000" && revokedLegacy["badge_pos_y"] == "0",
            "the old consumer retains the custom badge corner through revoked");
        Expect(revokedLegacy["emp_id"].Length == 0,
            "the old consumer retains the previous user's emp_id through revoked");
        Expect(revokedLegacy["badge_text"] == LegacyParseLines(WatchV1SafeBaseline.KvText)["badge_text"],
            "the old consumer retains the custom badge text through revoked");
        Expect(!revokedWire.Contains("custom-badge-A") && !revokedWire.Contains("EMP-A-001"),
            "the revoked wire leaked the previous user's custom badge/emp_id");

        // a revoked cache is idempotent: repeated revoked writes are Unchanged
        Expect(writer.WriteRevoked(userA, "10.1.2.3") == WatchV1CacheWriteResult.Unchanged,
            "a repeated revoked write was not idempotently ignored");
        Expect(reader.ReadVerified().CacheSeq == 2, "a repeated revoked write bumped cacheSeq");

        // the same rev can never clear revoked: only a HIGHER rev (a
        // re-provisioned re-registration) makes the device ready again
        Expect(writer.WriteReady("pol-target-42", 4242, hashA, kvA, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a same-rev ready write cleared revoked");
        Expect(writer.WriteReady("pol-default-01", 5000, ShaHex('d'), kvA, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "a higher-rev re-provisioned ready write was rejected");
        WatchV1CacheSnapshot ready = reader.ReadVerified();
        Expect(ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 5000 && ready.HighWaterRev == 5000 && ready.CacheSeq == 3,
            "the post-revocation ready wire did not round-trip");
        Console.WriteLine("PASS Cache_RevokedUsesSafeBaseline");
    }

    private static void Cache_EqualLowerAndMismatchedRevisionRules()
    {
        string dir = FixtureDir("cache-revisions");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('a');
        string kv = BuildReadyKv("\u90e8\u95e8A", "pol-target-42", 10, hashA);

        Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the first ready write failed");
        Expect(reader.ReadVerified().CacheSeq == 1, "the first ready write did not get cacheSeq 1");

        // equal rev: idempotent ONLY for the identical tuple and identity
        Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Unchanged,
            "the identical tuple was not idempotently ignored");
        Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userA, "10.1.2.3", "version-poll") == WatchV1CacheWriteResult.Unchanged,
            "the identical tuple from version-poll was not idempotently ignored");
        Expect(writer.WriteReady("pol-other-99", 10, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "an equal-rev different-policyId write was accepted");
        Expect(writer.WriteReady("pol-target-42", 10, ShaHex('z'), kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "an equal-rev different-hash write was accepted");
        WatchV1Identity userB = CacheId("user-b", 2, 200, 8);
        Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userB, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "an equal-rev different-identity write was accepted");

        // lower rev: rejected, and it never overwrites the trusted wire
        Expect(writer.WriteReady("pol-target-42", 9, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a lower-rev write was accepted");
        WatchV1CacheSnapshot kept = reader.ReadVerified();
        Expect(kept.PolicyId == "pol-target-42" && kept.EffectiveRev == 10 && kept.CacheSeq == 1 && kept.Source == "watch",
            "a rejected write overwrote the ready wire");

        // invalid inputs never reach the wire
        Expect(writer.WriteReady("pol-target-42", 11, "fnv:not-sha", kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a non-sha256 effective hash was accepted");
        Expect(writer.WriteReady("pol-target-42", 11, hashA, "broken\rkv", userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a lone-CR kv was accepted");
        Expect(writer.WriteReady("pol-target-42", 11, hashA, kv + "#hmac=1234\n", userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a kv with an embedded #hmac= line was accepted");
        WatchV1Identity unborn = CacheId("user-a", 1, 100, 0);
        Expect(writer.WriteReady("pol-target-42", 11, hashA, kv, unborn, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a generation-0 identity was accepted");
        Expect(writer.WriteReady("pol-target-42", 11, hashA, kv, userA, "10.1.2.3", "legacy") == WatchV1CacheWriteResult.Rejected,
            "the reserved legacy source was accepted by WriteReady");

        // higher rev: accepted and bumps the high-water
        string hashB = ShaHex('b');
        string kvB = BuildReadyKv("\u90e8\u95e8B", "pol-target-42", 11, hashB);
        Expect(writer.WriteReady("pol-target-42", 11, hashB, kvB, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "a higher-rev write was rejected");
        WatchV1CacheSnapshot bumped = reader.ReadVerified();
        Expect(bumped.HighWaterRev == 11 && bumped.CacheSeq == 2,
            "the higher-rev write did not bump the high-water/cacheSeq");

        // identity-pending can never be cleared at the same rev - only a
        // HIGHER rev for the new identity makes the device ready again
        Expect(writer.WriteIdentityPending(userB, "10.1.2.3") == WatchV1CacheWriteResult.Written,
            "the identity-pending write failed");
        Expect(writer.WriteIdentityPending(userB, "10.1.2.3") == WatchV1CacheWriteResult.Unchanged,
            "a repeated identity-pending write was not idempotently ignored");
        Expect(writer.WriteReady("pol-target-42", 11, hashB, kvB, userB, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "identity-pending was cleared at the same rev");
        Expect(writer.WriteReady("pol-target-42", 12, ShaHex('c'), kvB, userB, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "a higher-rev ready write after pending was rejected");
        WatchV1CacheSnapshot recovered = reader.ReadVerified();
        Expect(recovered.State == WatchV1CacheState.Ready && recovered.IdentityGeneration == 8 && recovered.CacheSeq == 4,
            "the post-pending ready wire did not round-trip");

        // a stale identity generation can never regress the fence
        Expect(writer.WriteIdentityPending(userA, "10.1.2.3") == WatchV1CacheWriteResult.Rejected,
            "a stale identity generation was accepted for identity-pending");
        Console.WriteLine("PASS Cache_EqualLowerAndMismatchedRevisionRules");
    }

    private static void Cache_TamperedHmacIsIgnored()
    {
        string dir = FixtureDir("cache-tamper");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('a');
        string kv = BuildReadyKv("\u90e8\u95e8A", "pol-target-42", 10, hashA);
        Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the ready write failed");
        string wire = store.Load();

        // every tampering of the trusted wire fails closed (null snapshot)
        store.Save(wire.Replace("dept=", "depa="));
        Expect(reader.ReadVerified() == null, "a tampered body still verified");
        store.Save(wire.Substring(0, wire.Length - 2) + "00");
        Expect(reader.ReadVerified() == null, "a tampered hmac still verified");
        store.Save(wire.Substring(0, wire.LastIndexOf('#')));
        Expect(reader.ReadVerified() == null, "a wire without an hmac line still verified");
        store.Save(wire.Replace("watch_state=ready", "watch_state=identity-pending"));
        Expect(reader.ReadVerified() == null, "a tampered metadata line still verified");
        store.Save(wire + "\n");
        Expect(reader.ReadVerified() == null, "a trailing newline after the hmac still verified");
        store.Save(wire.Replace("\nwatch_policy_id=", "\r\nwatch_policy_id="));
        Expect(reader.ReadVerified() == null, "a CRLF-injected wire still verified");
        store.Save(wire.Substring(0, wire.Length - 64) + wire.Substring(wire.Length - 64).ToUpper(CultureInfo.InvariantCulture));
        Expect(reader.ReadVerified() == null, "an UPPERCASE hmac still verified");

        // the LOCAL key is not the network secret: the wire never verifies
        // under a network credential (spec 11.4 key/domain separation)
        store.Save(wire);
        Expect(reader.ReadVerified() != null, "the restored good wire no longer verified");
        WatchV1CacheReader networkKeyReader = new WatchV1CacheReader(store, Secret());
        Expect(networkKeyReader.ReadVerified() == null,
            "the local cache verified under the NETWORK device secret");

        // the writer repairs a tampered cache: an unverifiable wire has no
        // baseline, so the next verified write rebuilds the cache
        store.Save(wire.Replace("dept=", "depa="));
        Expect(writer.WriteReady("pol-target-42", 5, ShaHex('e'), kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the writer could not repair a tampered cache");
        WatchV1CacheSnapshot repaired = reader.ReadVerified();
        Expect(repaired != null && repaired.EffectiveRev == 5 && repaired.CacheSeq == 1,
            "the repaired cache did not start a fresh baseline");
        Console.WriteLine("PASS Cache_TamperedHmacIsIgnored");
    }

    private static void Cache_EventLossRecoveredByTwoSecondPoll()
    {
        // the production hint event contract. The real SYSTEM/normal-user
        // DACL behaviour is verified on-site (Task 15); these tests never
        // touch the production event name or write production HKLM.
        Expect(WatchV1PolicyEvent.ProductionName == "Global\\NetGuardPolicyCacheChanged",
            "the production event name changed");
        Expect(WatchV1PolicyEvent.ServiceEventSddl ==
            "D:(A;;0x1F0003;;;SY)(A;;0x1F0003;;;BA)(A;;0x120004;;;IU)(A;;0x120004;;;S-1-5-14)",
            "the production event DACL is not SYSTEM/Admin set+reset, interactive wait+read");
        Expect(WatchV1PolicyEvent.ConsumerPollIntervalMs == 2000,
            "the consumer poll fallback is not 2 seconds");

        string dir = FixtureDir("cache-event");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        string eventName = "Local\\ng-cache-test-" + Guid.NewGuid().ToString("N");
        using (WatchV1PolicyEvent serviceEvent = WatchV1PolicyEvent.CreateServiceEvent(eventName, TestEventSddl))
        {
            Expect(serviceEvent != null, "the service event could not be created");
            using (WatchV1PolicyEvent consumer = WatchV1PolicyEvent.TryOpenConsumerEvent(eventName))
            {
                Expect(consumer != null, "the consumer could not open the event wait-only");
                WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), serviceEvent);
                WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
                WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
                string hashA = ShaHex('a');
                string kvA = BuildReadyKv("\u90e8\u95e8A", "pol-target-42", 10, hashA);

                // a consumer waiting BEFORE the write is woken by the set/reset signal
                bool[] woke = new bool[1];
                ManualResetEvent gate = new ManualResetEvent(false);
                Thread waiter = new Thread((ThreadStart)delegate
                {
                    gate.Set();
                    woke[0] = consumer.WaitOne(5000);
                });
                waiter.Start();
                Expect(gate.WaitOne(5000), "the waiter thread never started");
                Thread.Sleep(150);
                Expect(writer.WriteReady("pol-target-42", 10, hashA, kvA, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
                    "the first ready write failed");
                waiter.Join(5000);
                Expect(woke[0], "a consumer waiting on the event was not woken by the write");

                // a true duplicate write neither writes nor signals
                Expect(writer.WriteReady("pol-target-42", 10, hashA, kvA, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Unchanged,
                    "a duplicate write was not idempotently ignored");
                Expect(!consumer.WaitOne(150), "a duplicate write signaled the event");

                // EVENT LOSS: nobody is waiting while the real write signals
                // (the set/reset window closed before this consumer ever waited)
                string hashB = ShaHex('b');
                string kvB = BuildReadyKv("\u90e8\u95e8B", "pol-target-42", 11, hashB);
                Expect(writer.WriteReady("pol-target-42", 11, hashB, kvB, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
                    "the second ready write failed");
                Expect(!consumer.WaitOne(150),
                    "a consumer that missed the set/reset window still saw a signal");

                // the fixed 2-second local poll recovers the change WITHOUT
                // the event (no network request ever happens: the consumer
                // only re-reads, re-verifies and compares cacheSeq)
                WatchV1CacheSnapshot polled = reader.ReadVerified();
                Expect(polled != null && polled.CacheSeq == 2 && polled.PolicyId == "pol-target-42" && polled.EffectiveRev == 11,
                    "the poll fallback did not recover the event-lost change");
                Expect(store.Saves == 2, "polling wrote the store (the poll must be read-only)");
            }
        }
        Console.WriteLine("PASS Cache_EventLossRecoveredByTwoSecondPoll");
    }

    /// <summary>
    /// Fix I2: a store whose Load FAILS must never masquerade as "no baseline".
    /// The writer must propagate the failure and must never rebaseline, Save,
    /// signal the event, or change the trusted wire/high-water.
    /// </summary>
    private static void Cache_StoreReadFailureDoesNotRebaselineOrWrite()
    {
        string dir = FixtureDir("cache-store-failure");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        string eventName = "Local\\ng-cache-test-" + Guid.NewGuid().ToString("N");
        using (WatchV1PolicyEvent serviceEvent = WatchV1PolicyEvent.CreateServiceEvent(eventName, TestEventSddl))
        using (WatchV1PolicyEvent consumer = WatchV1PolicyEvent.TryOpenConsumerEvent(eventName))
        {
            Expect(serviceEvent != null, "the service event could not be created");
            Expect(consumer != null, "the consumer could not open the event wait-only");
            WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), serviceEvent);
            WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
            WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
            string hashA = ShaHex('a');
            string kv = BuildReadyKv("\u90e8\u95e8A", "pol-target-42", 10, hashA);
            Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
                "the ready write failed");
            string wireBefore = store.Load();
            Expect(!string.IsNullOrEmpty(wireBefore), "the ready wire was not persisted");

            // a consumer is blocked on the hint event while the reads fail
            bool[] woke = new bool[1];
            ManualResetEvent gate = new ManualResetEvent(false);
            Thread waiter = new Thread((ThreadStart)delegate
            {
                gate.Set();
                try { woke[0] = consumer.WaitOne(5000); }
                catch (Exception) { woke[0] = false; }
            });
            waiter.Start();
            Expect(gate.WaitOne(5000), "the waiter thread never started");
            Thread.Sleep(150);

            // the simulated HKLM read failure: every write must FAIL/propagate
            // (never a silent rebaseline that loses the trusted high-water)
            store.ThrowOnLoad = true;
            ExpectReject(delegate
            {
                writer.WriteReady("pol-default-01", 5000, ShaHex('f'), kv, userA, "10.1.2.3", "watch");
            }, "a store read failure rebaselined a HIGHER rev instead of propagating the failure");
            ExpectReject(delegate { writer.WriteIdentityPending(userA, "10.1.2.3"); },
                "a store read failure wrote an identity-pending baseline instead of propagating the failure");
            ExpectReject(delegate { writer.WriteRevoked(userA, "10.1.2.3"); },
                "a store read failure wrote a revoked baseline instead of propagating the failure");
            waiter.Join(5000);
            Expect(!woke[0], "a store read failure signaled the change event");
            store.ThrowOnLoad = false;

            // the trusted wire and high-water are byte-identical and intact
            Expect(store.Saves == 1, "a store read failure wrote the wire");
            Expect(store.Load() == wireBefore, "a store read failure changed the trusted wire");
            WatchV1CacheSnapshot kept = reader.ReadVerified();
            Expect(kept != null && kept.State == WatchV1CacheState.Ready
                && kept.PolicyId == "pol-target-42" && kept.EffectiveRev == 10
                && kept.HighWaterRev == 10 && kept.CacheSeq == 1,
                "a store read failure changed the trusted high-water/metadata");
        }
        Console.WriteLine("PASS Cache_StoreReadFailureDoesNotRebaselineOrWrite");
    }

    /// <summary>
    /// Fix I3: a STALE identity generation can never write a ready tuple again,
    /// even at a much higher rev; a legitimate 200 (generation at or above the
    /// current fence) is unaffected.
    /// </summary>
    private static void Cache_ReadyRejectsStaleIdentityEvenWithHigherRev()
    {
        string dir = FixtureDir("cache-stale-identity");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string hashA = ShaHex('a');
        string kv = BuildReadyKv("\u90e8\u95e8A", "pol-target-42", 10, hashA);
        Expect(writer.WriteReady("pol-target-42", 10, hashA, kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "the first ready write failed");

        // user B takes the console -> identity-pending at generation 8
        WatchV1Identity userB = CacheId("user-b", 2, 200, 8);
        Expect(writer.WriteIdentityPending(userB, "10.1.2.3") == WatchV1CacheWriteResult.Written,
            "the identity-pending write failed");
        string pendingWire = store.Load();
        WatchV1CacheSnapshot pending = reader.ReadVerified();
        Expect(pending != null && pending.State == WatchV1CacheState.IdentityPending
            && pending.IdentityGeneration == 8 && pending.HighWaterRev == 10,
            "the pending metadata did not round-trip");

        // user A's STALE generation-7 identity can never write ready again, not
        // even at a much higher rev - the fence cannot be regressed
        Expect(writer.WriteReady("pol-default-01", 5000, ShaHex('b'), kv, userA, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Rejected,
            "a stale identity generation wrote a ready tuple at a higher rev");
        Expect(store.Load() == pendingWire,
            "a stale higher-rev ready write changed the pending wire byte-for-byte");
        WatchV1CacheSnapshot stillPending = reader.ReadVerified();
        Expect(stillPending != null && stillPending.State == WatchV1CacheState.IdentityPending
            && stillPending.IdentityGeneration == 8 && stillPending.HighWaterRev == 10,
            "a stale higher-rev ready write changed the pending metadata");

        // a LEGITIMATE signed 200 for the CURRENT generation still makes it ready
        Expect(writer.WriteReady("pol-default-01", 11, ShaHex('c'), kv, userB, "10.1.2.3", "watch") == WatchV1CacheWriteResult.Written,
            "a legitimate current-generation 200 was rejected after pending");
        WatchV1CacheSnapshot ready = reader.ReadVerified();
        Expect(ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 11
            && ready.IdentityGeneration == 8 && ready.CacheSeq == 3,
            "the legitimate current-generation 200 did not become ready");
        Console.WriteLine("PASS Cache_ReadyRejectsStaleIdentityEvenWithHigherRev");
    }

    // ================= Task 9: APM transport, correlation, and trusted time =================

    /// <summary>A fixed wall-clock base for the transport fixtures (unix ms).</summary>
    private const long TransportWallBase = 1792000000000L;

    private static string Ts(long unixMs)
    {
        return WatchV1Timestamp.FormatUnixMs(unixMs);
    }

    private sealed class ScriptUptime : IWatchV1UptimeClock
    {
        internal long Ms;
        public long UptimeMs { get { return Ms; } }
    }

    private sealed class ScriptWall : IWatchV1WallClock
    {
        internal long Ms;
        public long UtcNowUnixMs { get { return Ms; } }
    }

    private sealed class MemoryTimeStore : IWatchV1TimeStore
    {
        internal WatchV1TimeRecord Record;
        internal int Saves;

        public WatchV1TimeRecord Load() { return Record; }
        public void Save(WatchV1TimeRecord record) { Saves++; Record = record; }
    }

    private sealed class FileTimeStore : IWatchV1TimeStore
    {
        private readonly string _path;
        private readonly UTF8Encoding _utf8 = new UTF8Encoding(false);

        internal FileTimeStore(string dir)
        {
            Directory.CreateDirectory(dir);
            _path = Path.Combine(dir, "trusted-time.txt");
        }

        public WatchV1TimeRecord Load()
        {
            try
            {
                if (!File.Exists(_path)) return null;
                return WatchV1TimeRecord.Decode(File.ReadAllText(_path, _utf8));
            }
            catch
            {
                return null;
            }
        }

        public void Save(WatchV1TimeRecord record)
        {
            File.WriteAllText(_path, WatchV1TimeRecord.Encode(record), _utf8);
        }
    }

    private sealed class ScriptedAsyncResult : IAsyncResult
    {
        private readonly object _state;

        internal ScriptedAsyncResult(object state)
        {
            _state = state;
        }

        public object AsyncState { get { return _state; } }
        public WaitHandle AsyncWaitHandle { get { return null; } }
        public bool CompletedSynchronously { get { return false; } }
        public bool IsCompleted { get { return true; } }
    }

    private sealed class ScriptedWebResponse : IWatchV1WebResponse
    {
        internal int Status;
        internal string Type;
        internal byte[] WireBytes;
        internal Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public int StatusCode { get { return Status; } }
        public string ContentType { get { return Type; } }
        public string Header(string name)
        {
            string value;
            return Headers.TryGetValue(name, out value) ? value : null;
        }
        public Stream OpenBody() { return new MemoryStream(WireBytes ?? new byte[0]); }
        public void Dispose() { }
    }

    /// <summary>
    /// The scripted HTTP request: it records what the transport built (URL,
    /// headers, total timeout, body) and lets the test complete or fail it in
    /// ANY order, as often as it likes, mirroring the late-completion races of
    /// a real stack. Abort() only counts (like a live aborted socket the
    /// callback stays pending until the script decides its fate).
    /// </summary>
    private sealed class ScriptedRequest : IWatchV1HttpRequest
    {
        internal readonly string Method;
        internal readonly string Url;
        internal readonly long TotalTimeoutMs;
        internal readonly Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        internal string ContentTypeValue;
        internal long ContentLengthValue = -1;
        internal int Aborts;
        internal byte[] WrittenBody;
        private ScriptedWebResponse _pending;
        private Exception _failWith;
        private AsyncCallback _onStream;
        private object _streamState;
        private AsyncCallback _onResponse;
        private object _responseState;

        internal ScriptedRequest(string method, string url, long totalTimeoutMs)
        {
            Method = method;
            Url = url;
            TotalTimeoutMs = totalTimeoutMs;
        }

        public void SetHeader(string name, string value) { Headers[name] = value; }
        public void SetContentType(string value) { ContentTypeValue = value; }
        public void SetContentLength(long value) { ContentLengthValue = value; }

        public IAsyncResult BeginGetRequestStream(AsyncCallback callback, object state)
        {
            _onStream = callback;
            _streamState = state;
            return new ScriptedAsyncResult(state);
        }

        public Stream EndGetRequestStream(IAsyncResult result)
        {
            return new ScriptedRequestStream(this);
        }

        public IAsyncResult BeginGetResponse(AsyncCallback callback, object state)
        {
            _onResponse = callback;
            _responseState = state;
            return new ScriptedAsyncResult(state);
        }

        public IWatchV1WebResponse EndGetResponse(IAsyncResult result)
        {
            if (_failWith != null) throw _failWith;
            return _pending;
        }

        public void Abort() { Aborts++; }

        internal void DeliverStream()
        {
            if (_onStream != null) _onStream(new ScriptedAsyncResult(_streamState));
        }

        internal void Complete(ScriptedWebResponse response)
        {
            _pending = response;
            if (_onResponse != null) _onResponse(new ScriptedAsyncResult(_responseState));
        }

        internal void Fail(Exception error)
        {
            _failWith = error;
            if (_onResponse != null) _onResponse(new ScriptedAsyncResult(_responseState));
        }
    }

    private sealed class ScriptedRequestStream : MemoryStream
    {
        private readonly ScriptedRequest _owner;

        internal ScriptedRequestStream(ScriptedRequest owner)
        {
            _owner = owner;
        }

        public override void Close()
        {
            try { _owner.WrittenBody = ToArray(); }
            catch (Exception) { }
            base.Close();
        }
    }

    private sealed class ScriptedWire : IWatchV1HttpWire
    {
        internal readonly List<ScriptedRequest> Requests = new List<ScriptedRequest>();

        public IWatchV1HttpRequest Create(string method, string url, long totalTimeoutMs)
        {
            ScriptedRequest request = new ScriptedRequest(method, url, totalTimeoutMs);
            Requests.Add(request);
            return request;
        }
    }

    /// <summary>
    /// A transport over the scripted wire with hand-pushed wall/monotonic
    /// clocks, an isolated time store, and a completion recorder.
    /// </summary>
    private sealed class TransportFixture
    {
        internal readonly ScriptedWire Wire = new ScriptedWire();
        internal readonly ScriptWall Wall = new ScriptWall();
        internal readonly ScriptUptime Uptime = new ScriptUptime();
        internal readonly WatchV1ApmTransport Transport;
        internal readonly List<WatchV1AttemptCompletion> Completions = new List<WatchV1AttemptCompletion>();

        internal TransportFixture(IWatchV1TimeStore store)
        {
            Wall.Ms = TransportWallBase;
            Transport = new WatchV1ApmTransport(Wire, "key-001", Secret(), Wall, new WatchV1TimeRecovery(Uptime, store));
        }

        internal WatchV1Attempt Begin(WatchV1TransportCall call)
        {
            return Transport.Begin(call, delegate(WatchV1AttemptCompletion completion)
            {
                lock (Completions) Completions.Add(completion);
            });
        }
    }

    private static WatchV1TransportCall WatchCall()
    {
        WatchV1TransportCall call = new WatchV1TransportCall();
        call.Method = "GET";
        call.Path = "/api/policy/watch";
        call.UrlBase = "http://127.0.0.1:8788";
        call.DeviceId = "PC-001";
        call.Hostname = "pc-001";
        call.Username = "user-a";
        call.SessionId = 1;
        call.LogonId = 100;
        call.IdentityGeneration = 7;
        call.AppliedTuple = CommonTuple();
        call.TimeoutMs = 28000;
        call.Body = new byte[0];
        return call;
    }

    private static WatchV1TransportCall VersionCall()
    {
        WatchV1TransportCall call = WatchCall();
        call.Path = "/api/policy/version";
        call.TimeoutMs = 0;
        return call;
    }

    private static string JsonText(string value)
    {
        StringBuilder b = new StringBuilder((value == null ? 0 : value.Length) + 2);
        b.Append('"');
        if (value != null)
        {
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '"' || c == '\\') { b.Append('\\').Append(c); continue; }
                if (c < 0x20)
                {
                    b.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    continue;
                }
                b.Append(c);
            }
        }
        b.Append('"');
        return b.ToString();
    }

    /// <summary>The fixed effective-flat business field set every 200 carries.</summary>
    private static WatchV1Policy BuildModelPolicy(string policyId)
    {
        WatchV1Policy policy = new WatchV1Policy();
        policy.PolicyId = policyId;
        policy.Fields["template"] = "{username} | {dept} | {ip} | {time}";
        policy.Fields["dept"] = "部门A";
        policy.Fields["timeFormat"] = "yyyy-MM-dd HH:mm";
        policy.Fields["fontFamily"] = "Microsoft YaHei";
        policy.Fields["colorRgb"] = "120,120,120";
        policy.Fields["screenshotPolicy"] = "audit";
        policy.Fields["wmOutlineColorRgb"] = null;          // empty flat string projects to null
        policy.Fields["badgeHoverAction"] = "hide";
        policy.Fields["badgeText"] = "泄露必究，拍照留痕";
        policy.Fields["badgeColorRgb"] = "178,34,34";
        policy.Fields["badgeBgColorRgb"] = null;             // empty flat string projects to null
        policy.Fields["shot_vault"] = "on";
        policy.Fields["forensic_fetch"] = "on";
        policy.Fields["shot_auto_sync"] = "off";
        policy.Fields["lineSpacing"] = "1.45";              // the decimal field enters NGPOL1 as an invariant 0.## string
        policy.Fields["opacity"] = 22L;
        policy.Fields["fontSize"] = 13L;
        policy.Fields["spacingX"] = 380L;
        policy.Fields["spacingY"] = 240L;
        policy.Fields["angle"] = -22L;
        policy.Fields["watermarkRefreshMs"] = 1000L;
        policy.Fields["wmOutlineWidth"] = 0L;
        policy.Fields["wmOutlineAlpha"] = 0L;
        policy.Fields["badgeFontSize"] = 17L;
        policy.Fields["badgeMarginRight"] = 40L;
        policy.Fields["badgeMarginTop"] = 14L;
        policy.Fields["badgePosX"] = 1000L;
        policy.Fields["badgePosY"] = 0L;
        policy.Fields["badgeBgAlpha"] = 80L;
        policy.Fields["badgeTextAlpha"] = 235L;
        policy.Fields["tileOffsetX"] = -100L;
        policy.Fields["tileOffsetY"] = 40L;
        policy.Fields["adaptiveStrength"] = 80L;
        policy.Fields["shot_vault_max_mb"] = 512L;
        policy.Fields["shot_vault_days"] = 90L;
        policy.Fields["isBold"] = false;
        policy.Fields["antiCapture"] = true;
        policy.Fields["adaptiveColor"] = true;
        policy.Fields["watermarkEnabled"] = true;
        policy.Fields["wmOutline"] = false;
        policy.Fields["badgeEnabled"] = true;
        policy.Fields["badgeHideOnHover"] = true;
        policy.Fields["badgePerMonitor"] = true;
        return policy;
    }

    private static string ModelHashFor(string policyId)
    {
        return "sha256:" + Sha256Hex(WatchV1Canonical.PolicyBytes(BuildModelPolicy(policyId)));
    }

    /// <summary>The flat JSON projection exactly as the server appends its meta tuple.</summary>
    private static string BuildFlatJson(string policyId, long rev, string hash)
    {
        StringBuilder b = new StringBuilder(640);
        b.Append('{');
        b.Append("\"template\":").Append(JsonText("{username} | {dept} | {ip} | {time}"));
        b.Append(",\"dept\":").Append(JsonText("部门A"));
        b.Append(",\"timeFormat\":").Append(JsonText("yyyy-MM-dd HH:mm"));
        b.Append(",\"fontFamily\":").Append(JsonText("Microsoft YaHei"));
        b.Append(",\"colorRgb\":").Append(JsonText("120,120,120"));
        b.Append(",\"screenshotPolicy\":").Append(JsonText("audit"));
        b.Append(",\"wmOutlineColorRgb\":").Append(JsonText(""));
        b.Append(",\"badgeHoverAction\":").Append(JsonText("hide"));
        b.Append(",\"badgeText\":").Append(JsonText("泄露必究，拍照留痕"));
        b.Append(",\"badgeColorRgb\":").Append(JsonText("178,34,34"));
        b.Append(",\"badgeBgColorRgb\":").Append(JsonText(""));
        b.Append(",\"shot_vault\":").Append(JsonText("on"));
        b.Append(",\"forensic_fetch\":").Append(JsonText("on"));
        b.Append(",\"shot_auto_sync\":").Append(JsonText("off"));
        b.Append(",\"opacity\":22,\"fontSize\":13,\"lineSpacing\":1.45,\"spacingX\":380,\"spacingY\":240,\"angle\":-22");
        b.Append(",\"watermarkRefreshMs\":1000,\"wmOutlineWidth\":0,\"wmOutlineAlpha\":0");
        b.Append(",\"badgeFontSize\":17,\"badgeMarginRight\":40,\"badgeMarginTop\":14,\"badgePosX\":1000,\"badgePosY\":0");
        b.Append(",\"badgeBgAlpha\":80,\"badgeTextAlpha\":235");
        b.Append(",\"tileOffsetX\":-100,\"tileOffsetY\":40,\"adaptiveStrength\":80");
        b.Append(",\"shot_vault_max_mb\":512,\"shot_vault_days\":90");
        b.Append(",\"isBold\":false,\"antiCapture\":true,\"adaptiveColor\":true,\"watermarkEnabled\":true,\"wmOutline\":false");
        b.Append(",\"badgeEnabled\":true,\"badgeHideOnHover\":true,\"badgePerMonitor\":true");
        b.Append(",\"updatedAt\":").Append(JsonText("2026-11-12 00:00:00"));
        b.Append(",\"policyRev\":5,\"policyHash\":").Append(JsonText("fnv:5"));
        b.Append(",\"effectivePolicyId\":").Append(JsonText(policyId));
        b.Append(",\"effectiveRev\":").Append(rev.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"effectiveHash\":").Append(JsonText(hash));
        b.Append('}');
        return b.ToString();
    }

    private static string BuildKvText(string policyId, long rev, string hash)
    {
        StringBuilder b = new StringBuilder(256);
        b.Append("# NetGuard server policy (v3.0) - persisted by SYSTEM service into HKLM\r\n");
        b.Append("template={username} | {dept} | {ip} | {time}\r\n");
        b.Append("dept=部门A\r\n");
        b.Append("watermark_enabled=1\r\n");
        b.Append("font_family=Microsoft YaHei\r\n");
        b.Append("line_spacing=1.45\r\n");
        b.Append("opacity=22\r\n");
        b.Append("font_size=13\r\n");
        b.Append("spacing_x=380\r\n");
        b.Append("spacing_y=240\r\n");
        b.Append("angle=-22\r\n");
        b.Append("policy_rev=5\r\n");
        b.Append("policy_hash=fnv:5\r\n");
        b.Append("effective_policy_id=").Append(policyId).Append("\r\n");
        b.Append("effective_rev=").Append(rev.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        b.Append("effective_hash=").Append(hash).Append("\r\n");
        return b.ToString();
    }

    /// <summary>The 200 body exactly in the server ChangedBody shape.</summary>
    private static byte[] BuildChangedBody(WatchV1Attempt attempt, WatchV1TransportCall call, string serverTimeUtc,
        string policyId, long rev, string hash, string kv, string flat, string remoteEndpointIp)
    {
        StringBuilder b = new StringBuilder(900);
        b.Append("{\"watchVersion\":1");
        b.Append(",\"requestId\":").Append(JsonText(attempt.Id));
        b.Append(",\"nonce\":").Append(JsonText(attempt.Nonce));
        b.Append(",\"clientWatchId\":").Append(JsonText(attempt.ClientWatchId));
        b.Append(",\"requestSeq\":").Append(attempt.RequestSeq.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"deviceId\":").Append(JsonText(call.DeviceId));
        b.Append(",\"hostname\":").Append(JsonText(call.Hostname));
        b.Append(",\"username\":").Append(JsonText(call.Username));
        b.Append(",\"sessionId\":").Append(call.SessionId.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"logonId\":").Append(call.LogonId.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"identityGeneration\":").Append(call.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"remoteEndpointIp\":").Append(JsonText(remoteEndpointIp));
        b.Append(",\"policyId\":").Append(JsonText(policyId));
        b.Append(",\"effectiveRev\":").Append(rev.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"effectiveHash\":").Append(JsonText(hash));
        b.Append(",\"kv\":").Append(JsonText(kv));
        b.Append(",\"flat\":").Append(JsonText(flat));
        b.Append(",\"serverTimeUtc\":").Append(JsonText(serverTimeUtc));
        b.Append('}');
        return Bytes(b.ToString());
    }

    private static byte[] ErrorBodyText(string requestId, string errorCode, string serverTimeUtc, long retryAfterMs)
    {
        StringBuilder b = new StringBuilder(160);
        b.Append("{\"watchVersion\":1,\"requestId\":").Append(JsonText(requestId));
        b.Append(",\"errorCode\":").Append(JsonText(errorCode));
        b.Append(",\"serverTimeUtc\":").Append(JsonText(serverTimeUtc));
        b.Append(",\"retryAfterMs\":").Append(retryAfterMs.ToString(CultureInfo.InvariantCulture));
        b.Append('}');
        return Bytes(b.ToString());
    }

    /// <summary>
    /// Signs a scripted wire response exactly the way the server renders it:
    /// the NGRSP1 canonical bytes over the status/path/correlation/tuple/
    /// error code/retry/body hash, echoed in the X-NetGuard-* headers.
    /// omitSignature renders the unsigned shape (untrusted network failure).
    /// </summary>
    private static ScriptedWebResponse BuildSignedResponse(WatchV1Attempt attempt, WatchV1TransportCall call,
        int status, string serverTimeUtc, string policyId, long effectiveRev, string effectiveHash,
        string errorCode, long retryAfterMs, byte[] body, string contentType, bool omitSignature)
    {
        WatchV1Response response = new WatchV1Response();
        response.Status = status;
        response.Path = call.Path;
        response.RequestId = attempt.Id;
        response.Nonce = attempt.Nonce;
        response.ClientWatchId = attempt.ClientWatchId;
        response.IdentityGeneration = attempt.IdentityGeneration;
        response.ServerTimeUtc = serverTimeUtc;
        response.Tuple.PolicyId = policyId;
        response.Tuple.EffectiveRev = effectiveRev;
        response.Tuple.EffectiveHash = effectiveHash;
        response.ErrorCode = errorCode;
        response.RetryAfterMs = retryAfterMs;
        response.Body = body ?? new byte[0];
        ScriptedWebResponse wire = new ScriptedWebResponse();
        wire.Status = status;
        wire.Type = contentType;
        wire.WireBytes = response.Body;
        if (!omitSignature)
        {
            wire.Headers["X-NetGuard-Signature"] =
                WatchV1Crypto.HmacBase64(Secret(), WatchV1Canonical.ResponseBytes(response));
            wire.Headers["X-NetGuard-Request-Id"] = attempt.Id;
            wire.Headers["X-NetGuard-Nonce"] = attempt.Nonce;
            wire.Headers["X-NetGuard-Client-Watch-Id"] = attempt.ClientWatchId;
            wire.Headers["X-NetGuard-Identity-Generation"] =
                attempt.IdentityGeneration.ToString(CultureInfo.InvariantCulture);
            wire.Headers["X-NetGuard-Server-Time"] = serverTimeUtc;
            wire.Headers["X-NetGuard-Policy-Id"] = policyId;
            wire.Headers["X-NetGuard-Effective-Rev"] = effectiveRev.ToString(CultureInfo.InvariantCulture);
            wire.Headers["X-NetGuard-Effective-Hash"] = effectiveHash;
            if (retryAfterMs >= 1000)
                wire.Headers["Retry-After"] = (retryAfterMs / 1000).ToString(CultureInfo.InvariantCulture);
        }
        return wire;
    }

    private static ScriptedWebResponse Signed200(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, string policyId, long rev)
    {
        string hash = ModelHashFor(policyId);
        string flat = BuildFlatJson(policyId, rev, hash);
        string kv = BuildKvText(policyId, rev, hash);
        byte[] body = BuildChangedBody(attempt, call, Ts(serverTimeMs), policyId, rev, hash, kv, flat, "10.1.2.3");
        return BuildSignedResponse(attempt, call, 200, Ts(serverTimeMs), policyId, rev, hash, "", 0,
            body, "application/json; charset=utf-8", false);
    }

    private static ScriptedWebResponse Signed204(WatchV1Attempt attempt, WatchV1TransportCall call, long serverTimeMs)
    {
        return BuildSignedResponse(attempt, call, 204, Ts(serverTimeMs),
            call.AppliedTuple.PolicyId, call.AppliedTuple.EffectiveRev, call.AppliedTuple.EffectiveHash,
            "", 0, new byte[0], null, false);
    }

    private static ScriptedWebResponse SignedError(WatchV1Attempt attempt, WatchV1TransportCall call,
        int status, string errorCode, long serverTimeMs, long retryAfterMs)
    {
        byte[] body = ErrorBodyText(attempt.Id, errorCode, Ts(serverTimeMs), retryAfterMs);
        return BuildSignedResponse(attempt, call, status, Ts(serverTimeMs), "", 0, "",
            errorCode, retryAfterMs, body, "application/json; charset=utf-8", false);
    }

    private static ScriptedWebResponse UnsignedError(WatchV1Attempt attempt, int status, string errorCode)
    {
        ScriptedWebResponse wire = new ScriptedWebResponse();
        wire.Status = status;
        wire.Type = "application/json; charset=utf-8";
        wire.WireBytes = ErrorBodyText(attempt.Id, errorCode, Ts(TransportWallBase), 1000);
        return wire;
    }

    /// <summary>A signed 200 whose WIRE body bytes were swapped after signing: the signed bodySha256 no longer matches the actual body.</summary>
    private static ScriptedWebResponse Signed200TamperedBody(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, string policyId, long rev)
    {
        ScriptedWebResponse response = Signed200(attempt, call, serverTimeMs, policyId, rev);
        response.WireBytes = Bytes("{\"watchVersion\":1,\"tampered\":true}");
        return response;
    }

    private static WatchV1AttemptCompletion CompletionOf(TransportFixture fixture, WatchV1Attempt attempt)
    {
        lock (fixture.Completions)
        {
            for (int i = 0; i < fixture.Completions.Count; i++)
                if (object.ReferenceEquals(fixture.Completions[i].Attempt, attempt)) return fixture.Completions[i];
        }
        return null;
    }

    private static int CompletionCount(TransportFixture fixture, WatchV1Attempt attempt)
    {
        int count = 0;
        lock (fixture.Completions)
        {
            for (int i = 0; i < fixture.Completions.Count; i++)
                if (object.ReferenceEquals(fixture.Completions[i].Attempt, attempt)) count++;
        }
        return count;
    }

    private static void Transport_Late200204409CannotChangeCurrentRequest()
    {
        TransportFixture fixture = new TransportFixture(new FileTimeStore(FixtureDir("transport-late")));
        WatchV1TransportCall call = WatchCall();
        WatchV1Attempt oldRequest = fixture.Begin(call);
        WatchV1Attempt newRequest = fixture.Begin(call);
        Expect(newRequest.RequestSeq == oldRequest.RequestSeq + 1,
            "a second attempt did not advance requestSeq");
        Expect(fixture.Transport.Correlation.RequestId == newRequest.Id,
            "the correlation did not track the newest attempt");
        Expect(fixture.Wire.Requests[0].Aborts == 1,
            "a new Begin did not abort the previous in-flight policy request");
        Expect(fixture.Wire.Requests[1].Aborts == 0, "the current policy request was aborted");

        long serverTimeNew = TransportWallBase + 40000;
        long serverTimeOld = TransportWallBase - 20000;   // 60 s earlier: feeding it must trip the rollback alarm

        // the NEW attempt completes first with a signed 200...
        fixture.Wire.Requests[1].Complete(Signed200(newRequest, call, serverTimeNew, "pol-target-42", 4242));
        // ...then the OLD signed 409/200/204 arrive late, each properly signed for the OLD attempt
        fixture.Wire.Requests[0].Complete(SignedError(oldRequest, call, 409, "watch_replaced", serverTimeOld, 0));
        fixture.Wire.Requests[0].Complete(Signed200(oldRequest, call, serverTimeOld, "pol-default-01", 41));
        fixture.Wire.Requests[0].Complete(Signed204(oldRequest, call, serverTimeNew));

        Expect(fixture.Completions.Count == 2,
            "the late old completions delivered more than the single terminal state each attempt owns");
        WatchV1AttemptCompletion oldCompletion = CompletionOf(fixture, oldRequest);
        WatchV1AttemptCompletion newCompletion = CompletionOf(fixture, newRequest);
        Expect(oldCompletion != null && newCompletion != null, "a completion went missing");
        Expect(!oldCompletion.IsCurrent, "an old 409 completion arriving after the new 200 was still current");
        Expect(oldCompletion.Kind == WatchV1CompletionKind.ValidResponse
            && oldCompletion.Response != null
            && oldCompletion.Response.ErrorCode == "watch_replaced",
            "the old 409 was not validated as a signed watch_replaced error");
        Expect(oldCompletion.Response.Status == 409, "the old completion lost the wire status");
        Expect(newCompletion.IsCurrent, "the completion of the current request was not current");
        Expect(newCompletion.Kind == WatchV1CompletionKind.ValidResponse
            && newCompletion.Response.Status == 200
            && newCompletion.Response.Tuple.EffectiveRev == 4242,
            "the current signed 200 was not fully validated");
        Expect(fixture.Transport.Correlation.RequestId == newRequest.Id,
            "a late 409 moved the correlation off the current request");
        Expect(!fixture.Transport.Time.AlarmRaised,
            "a stale response fed the trusted time and tripped the rollback alarm");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == serverTimeNew,
            "the stale 409/200/204 changed the trusted-time high-water");
        Console.WriteLine("PASS Transport_Late200204409CannotChangeCurrentRequest");
    }

    private static void Transport_NonceAndRequestIdAreFreshPerAttempt()
    {
        TransportFixture fixture = new TransportFixture(new MemoryTimeStore());
        WatchV1TransportCall call = WatchCall();
        WatchV1Attempt a = fixture.Begin(call);
        WatchV1Attempt b = fixture.Begin(call);
        Expect(a.Id != b.Id, "two attempts reused the same requestId");
        Expect(a.Nonce != b.Nonce, "two attempts reused the same nonce");
        Expect(a.RequestSeq == 1 && b.RequestSeq == 2, "requestSeq did not start at 1 and advance per attempt");
        Expect(string.Equals(a.ClientWatchId, b.ClientWatchId, StringComparison.Ordinal),
            "clientWatchId changed between attempts of one process");
        Regex hex32 = new Regex("^[0-9a-f]{32}$");
        Expect(hex32.IsMatch(a.Id) && hex32.IsMatch(b.Id) && hex32.IsMatch(a.Nonce)
            && hex32.IsMatch(b.Nonce) && hex32.IsMatch(a.ClientWatchId),
            "a random identifier was not 128-bit lowercase hex");

        ScriptedRequest ra = fixture.Wire.Requests[0];
        Expect(ra.Url.StartsWith("http://127.0.0.1:8788/api/policy/watch?", StringComparison.Ordinal),
            "the request URL was not base + path + query");
        Expect(ra.Url.Length <= 4096, "the watch URI exceeded the 4096 byte bound");
        Expect(ra.TotalTimeoutMs == 28000 + 7000,
            "the HTTP total timeout was not timeoutMs + 7000 ms");
        string query = ra.Url.Substring(ra.Url.IndexOf('?') + 1);
        IDictionary<string, string> q = WatchV1StrictJson.ParseQuery(query,
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "effectiveRev", "effectiveHash", "timeoutMs",
            "clientWatchId", "requestId", "requestSeq");
        Expect(q["requestId"] == a.Id && q["clientWatchId"] == a.ClientWatchId,
            "the query did not carry the fresh request correlation");
        Expect(q["requestSeq"] == "1" && q["timeoutMs"] == "28000",
            "the query did not carry requestSeq/timeoutMs");
        Expect(q["deviceId"] == "PC-001" && q["hostname"] == "pc-001" && q["username"] == "user-a",
            "the query did not carry the identity");
        Expect(q["sessionId"] == "1" && q["logonId"] == "100" && q["identityGeneration"] == "7",
            "the query did not carry the session/generation");
        Expect(q["policyId"] == "pol-default-01" && q["effectiveRev"] == "41"
            && q["effectiveHash"] == CommonTuple().EffectiveHash,
            "the query did not carry the applied tuple");
        Expect(ra.Headers["X-NetGuard-Key-Id"] == "key-001", "the key id header was missing");
        Expect(ra.Headers["X-NetGuard-Nonce"] == a.Nonce, "the nonce header did not match the attempt");
        Expect(WatchV1Timestamp.ParseUnixMs(ra.Headers["X-NetGuard-Timestamp"]) == TransportWallBase,
            "the signed timestamp was not the trusted (wall + offset) time");

        // the signed request verifies through the SERVER's canonical form, byte for byte
        WatchV1Request round = new WatchV1Request();
        round.Method = "GET";
        round.Path = "/api/policy/watch";
        round.DeviceId = q["deviceId"];
        round.Hostname = q["hostname"];
        round.Username = q["username"];
        round.SessionId = WatchV1StrictJson.Int64(q["sessionId"]);
        round.LogonId = WatchV1StrictJson.Int64(q["logonId"]);
        round.IdentityGeneration = WatchV1StrictJson.Int64(q["identityGeneration"]);
        round.PolicyId = q["policyId"];
        round.EffectiveRev = WatchV1StrictJson.Int64(q["effectiveRev"]);
        round.EffectiveHash = q["effectiveHash"];
        round.TimeoutMs = 28000;
        round.ClientWatchId = q["clientWatchId"];
        round.RequestId = q["requestId"];
        round.RequestSeq = WatchV1StrictJson.Int64(q["requestSeq"]);
        round.KeyId = ra.Headers["X-NetGuard-Key-Id"];
        round.Timestamp = ra.Headers["X-NetGuard-Timestamp"];
        round.Nonce = ra.Headers["X-NetGuard-Nonce"];
        round.Body = new byte[0];
        Expect(WatchV1Crypto.HmacBase64(Secret(), WatchV1Canonical.RequestBytes(round))
            == ra.Headers["X-NetGuard-Signature"],
            "the signed request did not verify through the server canonical form");

        // a version call materializes timeoutMs as 0 with no timeoutMs query field and a 7 s total timeout
        WatchV1Attempt c = fixture.Begin(VersionCall());
        ScriptedRequest rc = fixture.Wire.Requests[2];
        Expect(rc.TotalTimeoutMs == 7000, "a non-watch request did not get a 0 + 7000 ms total timeout");
        string versionQuery = rc.Url.Substring(rc.Url.IndexOf('?') + 1);
        // the version query parses cleanly WITHOUT timeoutMs in the allowlist:
        // a non-watch request never carries the field (it is materialized as 0)
        IDictionary<string, string> vq = WatchV1StrictJson.ParseQuery(versionQuery,
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "effectiveRev", "effectiveHash",
            "clientWatchId", "requestId", "requestSeq");
        Expect(vq["requestId"] == c.Id && vq["requestSeq"] == "3",
            "the version query did not carry its own correlation");

        // percent-encoding round trips through the server's strict single decode
        WatchV1TransportCall special = WatchCall();
        special.Username = "a+b%20 c&d=é";
        WatchV1Attempt d = fixture.Begin(special);
        ScriptedRequest rd = fixture.Wire.Requests[3];
        string specialQuery = rd.Url.Substring(rd.Url.IndexOf('?') + 1);
        IDictionary<string, string> sq = WatchV1StrictJson.ParseQuery(specialQuery,
            "watchVersion", "deviceId", "hostname", "username", "sessionId", "logonId",
            "identityGeneration", "policyId", "effectiveRev", "effectiveHash", "timeoutMs",
            "clientWatchId", "requestId", "requestSeq");
        Expect(sq["username"] == "a+b%20 c&d=é",
            "the query encoding did not round trip reserved characters through one strict decode");

        // a POST goes through BeginGetRequestStream: the body is written and bodySha256 is signed
        WatchV1TransportCall post = VersionCall();
        post.Method = "POST";
        post.Path = "/api/devices/rebind";
        post.Body = Bytes("{\"watchVersion\":1,\"probe\":true}");
        WatchV1Attempt e = fixture.Begin(post);
        ScriptedRequest re = fixture.Wire.Requests[4];
        re.DeliverStream();
        AssertBytes(post.Body, re.WrittenBody, "the POST body written through the request stream");
        Expect(re.ContentTypeValue == "application/json; charset=utf-8", "the POST content type was not JSON");
        Expect(re.ContentLengthValue == post.Body.Length, "the POST content length was not set");
        WatchV1Request roundPost = new WatchV1Request();
        roundPost.Method = "POST";
        roundPost.Path = "/api/devices/rebind";
        roundPost.DeviceId = "PC-001";
        roundPost.Hostname = "pc-001";
        roundPost.Username = "user-a";
        roundPost.SessionId = 1;
        roundPost.LogonId = 100;
        roundPost.IdentityGeneration = 7;
        roundPost.TimeoutMs = 0;
        roundPost.KeyId = re.Headers["X-NetGuard-Key-Id"];
        roundPost.Timestamp = re.Headers["X-NetGuard-Timestamp"];
        roundPost.Nonce = re.Headers["X-NetGuard-Nonce"];
        roundPost.Body = post.Body;
        roundPost.ClientWatchId = e.ClientWatchId;
        roundPost.RequestId = e.Id;
        roundPost.RequestSeq = e.RequestSeq;
        roundPost.PolicyId = "pol-default-01";
        roundPost.EffectiveRev = 41;
        roundPost.EffectiveHash = CommonTuple().EffectiveHash;
        Expect(WatchV1Crypto.HmacBase64(Secret(), WatchV1Canonical.RequestBytes(roundPost))
            == re.Headers["X-NetGuard-Signature"],
            "the POST signature did not cover bodySha256");
        Console.WriteLine("PASS Transport_NonceAndRequestIdAreFreshPerAttempt");
    }

    private static void Transport_OnlyCurrentSignedClockSkewCanSupplyTime()
    {
        string dir = FixtureDir("transport-clock");
        TransportFixture fixture = new TransportFixture(new FileTimeStore(dir));
        WatchV1TimeRecovery time = fixture.Transport.Time;
        WatchV1TransportCall call = WatchCall();
        time.BeginSampling();

        // an UNSIGNED unknown-key 401 is never a time source: untrusted network failure
        WatchV1Attempt a = fixture.Begin(call);
        fixture.Wire.Requests[0].Complete(UnsignedError(a, 401, "unknown_key"));
        WatchV1AttemptCompletion unsignedCompletion = CompletionOf(fixture, a);
        Expect(unsignedCompletion != null && unsignedCompletion.Kind == WatchV1CompletionKind.Unsigned,
            "an unsigned 401 was not classified as an untrusted network failure");
        Expect(unsignedCompletion.IsCurrent, "the unsigned 401 of the current request was not delivered as current");
        Expect(unsignedCompletion.Response == null && unsignedCompletion.Status == 401,
            "the unsigned 401 leaked trusted response content");
        Expect(time.PendingSampleCount == 0 && time.OffsetMs == 0,
            "an unsigned 401 supplied a trusted time sample");

        // a signed clock_skew for the CURRENT request supplies the first sample
        WatchV1Attempt b = fixture.Begin(call);
        fixture.Wall.Ms = TransportWallBase;
        fixture.Wire.Requests[1].Complete(SignedError(b, call, 401, "clock_skew", TransportWallBase + 7000, 1000));
        WatchV1AttemptCompletion skew = CompletionOf(fixture, b);
        Expect(skew != null && skew.Kind == WatchV1CompletionKind.ValidResponse
            && skew.Response.ErrorCode == "clock_skew" && skew.Response.RetryAfterMs == 1000,
            "the signed clock_skew was not validated");
        Expect(time.PendingSampleCount == 1, "the signed clock_skew did not supply a sample");

        // a signed 200 with a WRONG BODY HASH never supplies time: the signature covers bodySha256 of the actual bytes
        WatchV1Attempt c = fixture.Begin(call);
        fixture.Wall.Ms = TransportWallBase + 100;
        fixture.Wire.Requests[2].Complete(Signed200TamperedBody(c, call, TransportWallBase + 7300, "pol-target-42", 4242));
        WatchV1AttemptCompletion tampered = CompletionOf(fixture, c);
        Expect(tampered != null && tampered.Kind == WatchV1CompletionKind.InvalidResponse,
            "a tampered-body 200 was not rejected as an invalid response");
        Expect(tampered.InvalidReason == "signature", "the tampered body was not rejected by the body hash signature");
        Expect(time.PendingSampleCount == 1, "an invalid response supplied a trusted time sample");

        // a signed 404 route_unavailable is valid but is not a time source
        WatchV1Attempt d = fixture.Begin(call);
        fixture.Wire.Requests[3].Complete(SignedError(d, call, 404, "route_unavailable", TransportWallBase + 7400, 0));
        WatchV1AttemptCompletion notFound = CompletionOf(fixture, d);
        Expect(notFound != null && notFound.Kind == WatchV1CompletionKind.ValidResponse
            && notFound.Response.Status == 404,
            "the signed 404 route_unavailable was not validated");
        Expect(time.PendingSampleCount == 1, "a 404 route_unavailable supplied a trusted time sample");

        // a signed 204 for the current request supplies the second sample
        WatchV1Attempt e = fixture.Begin(call);
        fixture.Uptime.Ms = 1200;
        fixture.Wall.Ms = TransportWallBase + 200;
        fixture.Wire.Requests[4].Complete(Signed204(e, call, TransportWallBase + 7400));
        Expect(time.PendingSampleCount == 2, "the signed 204 did not supply the second sample");

        // a LATE signed clock_skew for the superseded attempt must not feed time
        WatchV1Attempt f = fixture.Begin(call);
        fixture.Wire.Requests[1].Complete(SignedError(b, call, 401, "clock_skew", TransportWallBase + 300000, 1000));
        Expect(CompletionCount(fixture, b) == 1, "a late completion was delivered for an already-terminal attempt");
        Expect(time.PendingSampleCount == 2, "a late clock_skew of a superseded request supplied a time sample");

        // the current request's signed 200 completes the series: the MEDIAN offset is adopted and persisted
        fixture.Uptime.Ms = 2500;
        fixture.Wall.Ms = TransportWallBase + 100;
        fixture.Wire.Requests[5].Complete(Signed200(f, call, TransportWallBase + 7800, "pol-target-42", 4242));
        Expect(time.Sampling == false && time.PendingSampleCount == 0,
            "the completed series did not close the sampling window");
        Expect(time.OffsetMs == 7200, "the median offset (7000,7200,7700) was not adopted");
        Expect(time.TrustedUnixMs(fixture.Wall.Ms) == fixture.Wall.Ms + 7200,
            "the trusted time did not apply the adopted offset");
        Expect(time.LastAuthenticatedServerTimeMs == TransportWallBase + 7800,
            "the adopted series did not set the authenticated server-time high-water");
        Expect(!time.AlarmRaised, "a valid series raised the time alarm");

        // the record survives a restart: a fresh recovery (identity/key rotation) loads the high-water
        WatchV1TimeRecovery reloaded = new WatchV1TimeRecovery(fixture.Uptime, new FileTimeStore(dir));
        Expect(reloaded.OffsetMs == 7200 && reloaded.LastAuthenticatedServerTimeMs == TransportWallBase + 7800,
            "the trusted-time high-water did not survive a restart");
        Console.WriteLine("PASS Transport_OnlyCurrentSignedClockSkewCanSupplyTime");
    }

    private static void Transport_ThreeSamplesUseMedianAndRejectRollback()
    {
        string dir = FixtureDir("transport-time-recovery");
        ScriptUptime uptime = new ScriptUptime();
        ScriptWall wall = new ScriptWall();
        wall.Ms = TransportWallBase;
        WatchV1TimeRecovery time = new WatchV1TimeRecovery(uptime, new FileTimeStore(dir));
        Expect(time.OffsetMs == 0 && time.LastAuthenticatedServerTimeMs == 0 && !time.Sampling,
            "a fresh store did not start without a trusted-time baseline");

        // three samples at least 1 s apart within 15 s: the MEDIAN offset is adopted
        time.BeginSampling();
        uptime.Ms = 1000;
        Expect(time.ObserveSample(TransportWallBase + 7000, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the first sample did not join the series");
        uptime.Ms = 2100;
        Expect(time.ObserveSample(TransportWallBase + 7300, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the second sample did not join the series");
        uptime.Ms = 3200;
        wall.Ms = TransportWallBase - 3600000;   // the LOCAL WALL CLOCK rolls back an hour between samples
        Expect(time.ObserveSample(TransportWallBase + 7800, wall.Ms) == WatchV1SampleOutcome.Adopted,
            "the third sample did not complete the series");
        Expect(time.OffsetMs == 7300,
            "the median offset of (7000, 7300, 3607800-outlier) was not adopted");
        Expect(time.TrustedUnixMs(wall.Ms) == wall.Ms + 7300,
            "the trusted time did not apply the adopted offset");
        Expect(time.LastAuthenticatedServerTimeMs == TransportWallBase + 7800,
            "the adoption did not persist the last authenticated server time");
        Expect(!time.Sampling && time.PendingSampleCount == 0, "the series stayed open after adoption");

        // the record codec round trips and rejects malformed vectors
        WatchV1TimeRecord record = new WatchV1TimeRecord();
        record.ServerTimeUnixMs = 1792000000000L;
        record.OffsetMs = -7200L;
        WatchV1TimeRecord decoded = WatchV1TimeRecord.Decode(WatchV1TimeRecord.Encode(record));
        Expect(decoded != null && decoded.ServerTimeUnixMs == 1792000000000L && decoded.OffsetMs == -7200L,
            "the trusted-time record did not round trip");
        string[] badRecords = new string[]
        {
            null, "", "NGTM2|1|0", "NGTM1|-1|0", "NGTM1||0", "NGTM1|1|", "NGTM1|1",
            "NGTM1|01|0", "NGTM1|+1|0", "NGTM1|1|x", "NGTM1|1|0|x", "NGTM1|1|0X", "NGTM1|1|0|2"
        };
        for (int i = 0; i < badRecords.Length; i++)
            Expect(WatchV1TimeRecord.Decode(badRecords[i]) == null,
                "a malformed trusted-time record was accepted: " + (badRecords[i] ?? "(null)"));

        // the record survives a restart (identity/key rotation never resets the high-water)
        WatchV1TimeRecovery reloaded = new WatchV1TimeRecovery(uptime, new FileTimeStore(dir));
        Expect(reloaded.OffsetMs == 7300 && reloaded.LastAuthenticatedServerTimeMs == TransportWallBase + 7800,
            "the trusted-time high-water did not survive a restart");

        // steady state: a forward sample advances the high-water
        Expect(time.ObserveSample(TransportWallBase + 9000, wall.Ms) == WatchV1SampleOutcome.SteadyAccepted,
            "a steady forward sample was not accepted");
        Expect(time.LastAuthenticatedServerTimeMs == TransportWallBase + 9000,
            "a steady forward sample did not advance the high-water");

        // a > 5 s rollback is rejected, alarmed, and triggers resampling without lowering the high-water
        Expect(time.ObserveSample(TransportWallBase + 2000, wall.Ms) == WatchV1SampleOutcome.RejectedRollback,
            "a 7 s rollback sample was not rejected");
        Expect(time.AlarmRaised, "a rejected rollback did not raise the time alarm");
        Expect(time.Sampling, "a rejected rollback did not trigger resampling");
        Expect(time.OffsetMs == 7300 && time.LastAuthenticatedServerTimeMs == TransportWallBase + 9000,
            "a rejected rollback changed the offset or lowered the high-water");
        // still inconsistent while resampling: time updates stop entirely
        Expect(time.ObserveSample(TransportWallBase + 1500, wall.Ms) == WatchV1SampleOutcome.RejectedRollback,
            "a repeated rollback during resampling was not rejected");
        Expect(time.TimeUpdatesStopped, "a repeated rollback during resampling did not stop time updates");
        Expect(time.ObserveSample(TransportWallBase + 9500, wall.Ms) == WatchV1SampleOutcome.Stopped,
            "a sample was processed after time updates were stopped");
        time.ResumeUpdates();
        Expect(!time.TimeUpdatesStopped && !time.AlarmRaised,
            "the ops remediation did not resume time updates or clear the alarm");

        // minor hardening: an in-tolerance adoption can never LOWER the persisted
        // high-water (its third sample stays below the current high-water, but only
        // by 2 s - inside the 5 s rollback tolerance, so it is not a rejection)
        time.BeginSampling();
        uptime.Ms = 40000;
        Expect(time.ObserveSample(TransportWallBase + 8600, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the first in-tolerance sample did not join the series");
        uptime.Ms = 41200;
        Expect(time.ObserveSample(TransportWallBase + 8700, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the second in-tolerance sample did not join the series");
        uptime.Ms = 42400;
        Expect(time.ObserveSample(TransportWallBase + 8800, wall.Ms) == WatchV1SampleOutcome.Adopted,
            "an in-tolerance series did not adopt its median offset");
        Expect(time.LastAuthenticatedServerTimeMs == TransportWallBase + 9000,
            "an in-tolerance adoption lowered the persisted trusted-time high-water");

        // sampling hygiene on a fresh store: too soon is skipped, drift fails the series, a late third sample misses the window
        WatchV1TimeRecovery fresh =
            new WatchV1TimeRecovery(uptime, new FileTimeStore(FixtureDir("transport-time-window")));
        fresh.BeginSampling();
        uptime.Ms = 5000;
        Expect(fresh.ObserveSample(TransportWallBase + 100000, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the first sample of a fresh series did not join");
        uptime.Ms = 5500;
        Expect(fresh.ObserveSample(TransportWallBase + 101000, wall.Ms) == WatchV1SampleOutcome.Skipped,
            "a sample under 1 s after the previous one was not skipped");
        Expect(fresh.PendingSampleCount == 1, "a skipped sample changed the series");
        // serverTime delta 20 s vs a 2.1 s monotonic delta: drift, the series fails
        uptime.Ms = 7100;
        Expect(fresh.ObserveSample(TransportWallBase + 120000, wall.Ms) == WatchV1SampleOutcome.RejectedDrift,
            "a sample whose serverTime delta disagrees with the monotonic delta was not rejected");
        Expect(!fresh.Sampling, "a drift rejection left the series open");
        // a third sample beyond the 15 s window fails the series
        fresh.BeginSampling();
        uptime.Ms = 8000;
        Expect(fresh.ObserveSample(TransportWallBase + 121000, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the first sample of the retried series did not join");
        uptime.Ms = 9100;
        Expect(fresh.ObserveSample(TransportWallBase + 122100, wall.Ms) == WatchV1SampleOutcome.Collected,
            "the second sample of the retried series did not join");
        uptime.Ms = 24000;
        Expect(fresh.ObserveSample(TransportWallBase + 123000, wall.Ms) == WatchV1SampleOutcome.SeriesWindowMiss,
            "a series completing after the 15 s window was not failed");
        Expect(!fresh.Sampling && fresh.OffsetMs == 0,
            "a window-missed series adopted an offset or stayed open");
        Console.WriteLine("PASS Transport_ThreeSamplesUseMedianAndRejectRollback");
    }

    private static void Transport_AbortInvalidatesCallbacks()
    {
        TransportFixture fixture = new TransportFixture(new FileTimeStore(FixtureDir("transport-abort")));
        WatchV1TransportCall call = WatchCall();
        WatchV1Attempt a = fixture.Begin(call);
        fixture.Transport.AbortCurrent();
        Expect(fixture.Wire.Requests[0].Aborts == 1, "AbortCurrent did not abort the in-flight request");
        Expect(fixture.Transport.Correlation.RequestId == a.Id,
            "an abort moved the correlation off the aborted attempt");

        // the real APM abort completion: HttpWebRequest Abort raises the pending callback with RequestCanceled
        fixture.Wire.Requests[0].Fail(
            new WebException("aborted", null, WebExceptionStatus.RequestCanceled, null));
        Expect(fixture.Completions.Count == 1, "the abort did not produce exactly one completion");
        WatchV1AttemptCompletion aborted = CompletionOf(fixture, a);
        Expect(aborted != null && aborted.Kind == WatchV1CompletionKind.Aborted && !aborted.IsCurrent,
            "the abort completion was current or misclassified");
        Expect(aborted.Response == null, "an aborted attempt delivered trusted response content");

        // a late signed 200 on the aborted attempt is swallowed: the terminal state never reopens
        fixture.Wire.Requests[0].Complete(Signed200(a, call, TransportWallBase - 60000, "pol-default-01", 41));
        Expect(fixture.Completions.Count == 1,
            "a late completion on an aborted attempt was delivered a second time");
        Expect(!fixture.Transport.Time.AlarmRaised,
            "a late response on an aborted attempt fed the trusted time");

        // an abort with nothing in flight is a no-op
        fixture.Transport.AbortCurrent();
        Expect(fixture.Completions.Count == 1, "an abort with nothing in flight delivered a completion");

        // the CURRENT attempt completes normally, then an aborted (validated but inert) 204 arrives late
        WatchV1Attempt b = fixture.Begin(call);
        fixture.Transport.AbortCurrent();
        WatchV1Attempt c = fixture.Begin(call);
        fixture.Wire.Requests[2].Complete(Signed200(c, call, TransportWallBase, "pol-target-42", 4242));
        WatchV1AttemptCompletion current = CompletionOf(fixture, c);
        Expect(current != null && current.IsCurrent && current.Kind == WatchV1CompletionKind.ValidResponse,
            "the fresh current attempt did not complete as a validated current response");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == TransportWallBase,
            "the current 200 did not advance the trusted-time high-water");

        // b was aborted and superseded: its validated 204 arrives with a server time 60 s earlier -
        // delivered INERT (never current), and it must not feed time (which would trip the rollback alarm)
        fixture.Wire.Requests[1].Complete(Signed204(b, call, TransportWallBase - 60000));
        Expect(fixture.Completions.Count == 3,
            "the aborted attempt's late 204 did not deliver its single terminal completion");
        WatchV1AttemptCompletion inert = CompletionOf(fixture, b);
        Expect(inert != null && inert.Kind == WatchV1CompletionKind.ValidResponse && !inert.IsCurrent,
            "a validated completion for an aborted attempt was current");
        Expect(inert.Response.Status == 204, "the inert 204 lost its status");
        Expect(!fixture.Transport.Time.AlarmRaised,
            "an aborted attempt's late response fed the trusted time and tripped the rollback alarm");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == TransportWallBase,
            "an aborted attempt's late response changed the trusted-time high-water");
        Console.WriteLine("PASS Transport_AbortInvalidatesCallbacks");
    }

    /// <summary>
    /// The /api/policy/version 200 body exactly in the server VersionBody shape
    /// (Task 6): the full ChangedBody field set MINUS kv/flat.
    /// </summary>
    private static byte[] BuildVersionBody(WatchV1Attempt attempt, WatchV1TransportCall call,
        string serverTimeUtc, string policyId, long rev, string hash)
    {
        StringBuilder b = new StringBuilder(320);
        b.Append("{\"watchVersion\":1");
        b.Append(",\"requestId\":").Append(JsonText(attempt.Id));
        b.Append(",\"nonce\":").Append(JsonText(attempt.Nonce));
        b.Append(",\"clientWatchId\":").Append(JsonText(attempt.ClientWatchId));
        b.Append(",\"requestSeq\":").Append(attempt.RequestSeq.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"deviceId\":").Append(JsonText(call.DeviceId));
        b.Append(",\"hostname\":").Append(JsonText(call.Hostname));
        b.Append(",\"username\":").Append(JsonText(call.Username));
        b.Append(",\"sessionId\":").Append(call.SessionId.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"logonId\":").Append(call.LogonId.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"identityGeneration\":").Append(call.IdentityGeneration.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"remoteEndpointIp\":").Append(JsonText("10.1.2.3"));
        b.Append(",\"policyId\":").Append(JsonText(policyId));
        b.Append(",\"effectiveRev\":").Append(rev.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"effectiveHash\":").Append(JsonText(hash));
        b.Append(",\"serverTimeUtc\":").Append(JsonText(serverTimeUtc));
        b.Append('}');
        return Bytes(b.ToString());
    }

    /// <summary>A signed /api/policy/version 200 in the real Task 6 VersionBody shape (no kv/flat).</summary>
    private static ScriptedWebResponse Version200(WatchV1Attempt attempt, WatchV1TransportCall call, long serverTimeMs)
    {
        WatchV1Tuple tuple = call.AppliedTuple;
        byte[] body = BuildVersionBody(attempt, call, Ts(serverTimeMs),
            tuple.PolicyId, tuple.EffectiveRev, tuple.EffectiveHash);
        return BuildSignedResponse(attempt, call, 200, Ts(serverTimeMs),
            tuple.PolicyId, tuple.EffectiveRev, tuple.EffectiveHash, "", 0,
            body, "application/json; charset=utf-8", false);
    }

    private static void Transport_Version200UsesVersionSchemaWithoutKvFlat()
    {
        TransportFixture fixture = new TransportFixture(new MemoryTimeStore());
        WatchV1TransportCall call = VersionCall();

        // a healthy /api/policy/version 200 in the REAL Task 6 VersionBody shape
        // (16 fields, NO kv/flat) must validate - and feed the trusted time
        WatchV1Attempt a = fixture.Begin(call);
        fixture.Wire.Requests[0].Complete(Version200(a, call, TransportWallBase + 5000));
        WatchV1AttemptCompletion version = CompletionOf(fixture, a);
        Expect(version != null, "the version request did not deliver its completion");
        Expect(version.Kind == WatchV1CompletionKind.ValidResponse,
            "a healthy version 200 in the VersionBody shape was rejected");
        Expect(version.IsCurrent, "the current version 200 was not delivered as current");
        Expect(version.Response.Status == 200
            && version.Response.Tuple.PolicyId == "pol-default-01"
            && version.Response.Tuple.EffectiveRev == 41,
            "the version tuple did not round trip");
        Expect(version.Response.RemoteEndpointIp == "10.1.2.3",
            "the version identity echo did not round trip");
        Expect(version.Response.Kv.Length == 0 && version.Response.FlatJson.Length == 0
            && version.Response.RecomputedEffectiveHash.Length == 0,
            "a version response carried KV/flat content or a recomputed hash");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == TransportWallBase + 5000,
            "the version 200 did not feed the trusted time");

        // strictness is unchanged: a version 200 with an UNKNOWN field is rejected
        WatchV1Attempt b = fixture.Begin(call);
        byte[] withExtra = BuildVersionBody(b, call, Ts(TransportWallBase + 5100),
            "pol-default-01", 41, CommonTuple().EffectiveHash);
        string withExtraJson = Encoding.UTF8.GetString(withExtra);
        withExtraJson = withExtraJson.Substring(0, withExtraJson.Length - 1) + ",\"extra\":true}";
        ScriptedWebResponse unknownField = BuildSignedResponse(b, call, 200, Ts(TransportWallBase + 5100),
            "pol-default-01", 41, CommonTuple().EffectiveHash, "", 0,
            Bytes(withExtraJson), "application/json; charset=utf-8", false);
        fixture.Wire.Requests[1].Complete(unknownField);
        WatchV1AttemptCompletion rejected = CompletionOf(fixture, b);
        Expect(rejected != null && rejected.Kind == WatchV1CompletionKind.InvalidResponse,
            "a version 200 with an unknown field was not rejected");
        Expect(rejected.InvalidReason == "body_schema", "the unknown field was not rejected by the schema");

        // strictness is unchanged: a tampered version 200 body fails the signature
        WatchV1Attempt c = fixture.Begin(call);
        ScriptedWebResponse tampered = Version200(c, call, TransportWallBase + 5200);
        tampered.WireBytes = Bytes("{\"watchVersion\":1,\"tampered\":true}");
        fixture.Wire.Requests[2].Complete(tampered);
        WatchV1AttemptCompletion tamperedCompletion = CompletionOf(fixture, c);
        Expect(tamperedCompletion != null && tamperedCompletion.Kind == WatchV1CompletionKind.InvalidResponse,
            "a tampered version 200 was not rejected");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == TransportWallBase + 5000,
            "an invalid version response fed the trusted time");

        // a full snapshot (kv/flat) sent to a VERSION call is an unknown-field rejection
        WatchV1Attempt d = fixture.Begin(call);
        fixture.Wire.Requests[3].Complete(Signed200(d, call, TransportWallBase + 5300, "pol-target-42", 4242));
        WatchV1AttemptCompletion wrongShape = CompletionOf(fixture, d);
        Expect(wrongShape != null && wrongShape.Kind == WatchV1CompletionKind.InvalidResponse,
            "a full-snapshot body on a version call was not rejected by the version schema");

        // the watch and full-policy full-snapshot validation does not regress
        WatchV1TransportCall watchCall = WatchCall();
        WatchV1Attempt e = fixture.Begin(watchCall);
        fixture.Wire.Requests[4].Complete(Signed200(e, watchCall, TransportWallBase + 5400, "pol-target-42", 4242));
        WatchV1AttemptCompletion watched = CompletionOf(fixture, e);
        Expect(watched != null && watched.Kind == WatchV1CompletionKind.ValidResponse
            && watched.Response.Tuple.EffectiveRev == 4242,
            "the watch full-snapshot 200 stopped validating");
        Expect(watched.Response.RecomputedEffectiveHash == watched.Response.Tuple.EffectiveHash,
            "the watch full-snapshot 200 lost its recomputed effective hash");
        Expect(watched.Response.Kv.Length > 0 && watched.Response.FlatJson.Length > 0,
            "the watch full-snapshot 200 lost its KV/flat projections");
        WatchV1TransportCall fullPolicy = WatchCall();
        fullPolicy.Path = "/api/policy";
        fullPolicy.TimeoutMs = 0;
        WatchV1Attempt f = fixture.Begin(fullPolicy);
        fixture.Wire.Requests[5].Complete(Signed200(f, fullPolicy, TransportWallBase + 5500, "pol-target-42", 4242));
        WatchV1AttemptCompletion full = CompletionOf(fixture, f);
        Expect(full != null && full.Kind == WatchV1CompletionKind.ValidResponse,
            "the full-policy full-snapshot 200 stopped validating");
        Console.WriteLine("PASS Transport_Version200UsesVersionSchemaWithoutKvFlat");
    }

    private static void Transport_RealTimerTimeoutCompletesOnceAndDoesNotFeedTime()
    {
        TransportFixture fixture = new TransportFixture(new MemoryTimeStore());
        WatchV1TransportCall call = VersionCall();
        WatchV1Attempt a = fixture.Begin(call);
        Expect(fixture.Wire.Requests[0].TotalTimeoutMs == 7000,
            "the version total timeout was not 0 + 7000 ms");
        Expect(fixture.Wire.Requests[0].Aborts == 0, "the request was aborted before the timer fired");
        long waterBefore = fixture.Transport.Time.LastAuthenticatedServerTimeMs;

        // REAL waiting: the one-shot timer fires at 7000 ms and Aborts the wire request once
        Thread.Sleep(7600);
        Expect(fixture.Wire.Requests[0].Aborts == 1,
            "the total-timeout timer did not abort the in-flight wire request");
        Expect(fixture.Completions.Count == 0,
            "the timer abort delivered a completion on its own");

        // the stack then raises the pending callback with RequestCanceled:
        // exactly ONE Timeout terminal, not current, no trusted content, no time feed
        fixture.Wire.Requests[0].Fail(
            new WebException("timeout", null, WebExceptionStatus.RequestCanceled, null));
        Expect(fixture.Completions.Count == 1, "the timeout did not produce exactly one completion");
        WatchV1AttemptCompletion timedOut = fixture.Completions[0];
        Expect(timedOut.Attempt == a, "the timeout completion belonged to another attempt");
        Expect(timedOut.Kind == WatchV1CompletionKind.Timeout,
            "the timer cancellation was not classified as a timeout");
        Expect(!timedOut.IsCurrent, "the timed-out attempt completed as current");
        Expect(timedOut.Response == null && timedOut.Status == -1,
            "the timeout delivered trusted response content");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == waterBefore,
            "the timeout fed the trusted time");

        // a duplicated late RequestCanceled is swallowed by the terminal CAS
        fixture.Wire.Requests[0].Fail(
            new WebException("timeout", null, WebExceptionStatus.RequestCanceled, null));
        Expect(fixture.Completions.Count == 1,
            "a duplicated late cancellation delivered a second completion");

        // the next attempt is healthy: a fresh current version 200 validates and feeds time
        WatchV1Attempt b = fixture.Begin(call);
        Expect(fixture.Wire.Requests[1].Aborts == 0, "the fresh attempt inherited an abort");
        fixture.Wall.Ms = TransportWallBase + 30000;
        fixture.Wire.Requests[1].Complete(Version200(b, call, TransportWallBase + 30000));
        WatchV1AttemptCompletion healthy = CompletionOf(fixture, b);
        Expect(healthy != null && healthy.IsCurrent && healthy.Kind == WatchV1CompletionKind.ValidResponse,
            "the transport did not return to a healthy current state after the timeout");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == TransportWallBase + 30000,
            "the healthy post-timeout response did not feed the trusted time");
        Expect(fixture.Transport.Correlation.RequestId == b.Id,
            "the correlation did not track the post-timeout current attempt");
        Console.WriteLine("PASS Transport_RealTimerTimeoutCompletesOnceAndDoesNotFeedTime");
    }

    private static void Transport_TenThousandOutOfOrderCompletionStorm()
    {
        MemoryTimeStore store = new MemoryTimeStore();
        TransportFixture fixture = new TransportFixture(store);
        WatchV1TransportCall call = WatchCall();
        List<WatchV1Attempt> attempts = new List<WatchV1Attempt>(10500);
        List<WatchV1TransportCall> calls = new List<WatchV1TransportCall>(10500);
        Dictionary<string, int> deliveries = new Dictionary<string, int>(10500, StringComparer.Ordinal);

        // pre-feed the trusted-time high-water so any wrong (stale) feed trips the rollback alarm
        WatchV1Attempt seed = fixture.Begin(call);
        calls.Add(call);
        attempts.Add(seed);
        fixture.Wire.Requests[0].Complete(Signed200(seed, call, TransportWallBase, "pol-default-01", 41));
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs == TransportWallBase,
            "the storm seed did not establish the trusted-time high-water");

        uint prng = 123456789U;
        int begun = 1;
        int outOfOrderEvents = 0;
        for (int i = 1; i <= 20000; i++)
        {
            prng = prng * 1664525U + 1013904223U;
            int action = (int)((prng >> 16) & 7);
            WatchV1TransportCall thisCall = (i & 1) == 0 ? WatchCall() : VersionCall();
            if (action <= 2)
            {
                WatchV1Attempt attempt = fixture.Begin(thisCall);
                calls.Add(thisCall);
                attempts.Add(attempt);
                begun++;
                fixture.Wall.Ms = TransportWallBase + i;
                fixture.Uptime.Ms = i * 10;
            }
            else if (action == 3)
            {
                fixture.Transport.AbortCurrent();
                outOfOrderEvents++;
            }
            else
            {
                if (attempts.Count == 0) continue;
                prng = prng * 1664525U + 1013904223U;
                int index = (int)((prng >> 8) % (uint)attempts.Count);
                ScriptedRequest request = fixture.Wire.Requests[index];
                WatchV1Attempt owner = attempts[index];
                WatchV1TransportCall ownerCall = calls[index];
                bool current = index == attempts.Count - 1;
                long serverTime = current
                    ? TransportWallBase + i * 100
                    : TransportWallBase - 3600000;   // stale completions are an hour back: feeding them trips the alarm
                prng = prng * 1664525U + 1013904223U;
                int kind = (int)((prng >> 4) & 3);
                switch (kind)
                {
                    case 0: request.Complete(Signed200(owner, ownerCall, serverTime, "pol-target-42", 4242)); break;
                    case 1: request.Complete(Signed204(owner, ownerCall, serverTime)); break;
                    case 2: request.Complete(SignedError(owner, ownerCall, 409, "watch_replaced", serverTime, 0)); break;
                    default:
                        request.Fail(new WebException("canceled", null, WebExceptionStatus.RequestCanceled, null));
                        break;
                }
                outOfOrderEvents++;
                lock (fixture.Completions)
                {
                    for (int d = 0; d < fixture.Completions.Count; d++)
                    {
                        WatchV1AttemptCompletion completion = fixture.Completions[d];
                        int count;
                        deliveries.TryGetValue(completion.Attempt.Id, out count);
                        deliveries[completion.Attempt.Id] = count + 1;
                    }
                    fixture.Completions.Clear();
                }
            }
        }
        Expect(outOfOrderEvents >= 10000,
            "the storm did not exercise 10000 out-of-order completion/abort events: " + outOfOrderEvents);

        foreach (KeyValuePair<string, int> entry in deliveries)
            Expect(entry.Value <= 1,
                "an attempt delivered more than one completion under the out-of-order storm: " + entry.Key);
        Expect(fixture.Wire.Requests.Count == begun,
            "the transport created a duplicated network operation (wire requests != attempts)");
        int maxAborts = 0;
        for (int r = 0; r < fixture.Wire.Requests.Count; r++)
            maxAborts = Math.Max(maxAborts, fixture.Wire.Requests[r].Aborts);
        Expect(maxAborts <= 1, "a single attempt was aborted more than once");
        Expect(!fixture.Transport.Time.AlarmRaised,
            "a stale or aborted completion fed the trusted time during the storm");
        Expect(fixture.Transport.Time.LastAuthenticatedServerTimeMs >= TransportWallBase,
            "the trusted-time high-water regressed during the storm");

        // the state machine is still healthy: a fresh current attempt completes as current
        WatchV1Attempt last = fixture.Begin(call);
        fixture.Wall.Ms = TransportWallBase + 200000;
        fixture.Wire.Requests[fixture.Wire.Requests.Count - 1]
            .Complete(Signed200(last, call, TransportWallBase + 200000, "pol-target-42", 4242));
        WatchV1AttemptCompletion lastCompletion = CompletionOf(fixture, last);
        Expect(lastCompletion != null && lastCompletion.IsCurrent
            && lastCompletion.Kind == WatchV1CompletionKind.ValidResponse
            && lastCompletion.Response.Tuple.EffectiveRev == 4242,
            "the transport did not return to a healthy current state after the storm");
        Expect(fixture.Transport.Correlation.RequestId == last.Id,
            "the correlation did not track the post-storm current attempt");
        Console.WriteLine("PASS Transport_TenThousandOutOfOrderCompletionStorm");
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
        string root;
        string suite;
        if (ParseArguments(args, out root, out suite) != 0)
            return 2;
        if (root == null)
            root = Path.Combine(Path.GetTempPath(), "watch-v1-client-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        _fixtureRoot = root;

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

    /// <summary>
    /// Command Contract argument parsing: the first non-option argument is the
    /// data root directory, "--suite" must be followed by a suite name, "All"
    /// stays reserved, an unknown suite or a usage error exits 2. The root is
    /// never treated as a suite name.
    /// </summary>
    private static int ParseArguments(string[] args, out string root, out string suite)
    {
        root = null;
        suite = "All";
        bool suiteSeen = false;
        if (args == null) return 0;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == null || args[i].Length == 0)
            {
                Console.WriteLine("Empty argument: " + (args[i] == null ? "(null)" : "(empty)"));
                return 2;
            }
            if (args[i] == "--suite")
            {
                if (suiteSeen || i + 1 >= args.Length)
                {
                    Console.WriteLine("Usage: WatchV1ClientTests.exe [temp-root] [--suite <name>]");
                    return 2;
                }
                suiteSeen = true;
                suite = args[++i];
            }
            else if (args[i][0] == '-')
            {
                Console.WriteLine("Unknown option: " + args[i]);
                return 2;
            }
            else if (root == null)
            {
                root = args[i];
            }
            else
            {
                Console.WriteLine("Unexpected argument: " + args[i]);
                return 2;
            }
        }
        return 0;
    }
}
