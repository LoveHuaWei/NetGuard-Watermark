using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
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
