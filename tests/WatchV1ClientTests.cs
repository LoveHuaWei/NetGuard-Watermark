using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Drawing;
using System.Drawing.Imaging;
using NetGuard.Service;
using NetGuard.Watermark;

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
        tests.Add(new TestEntry("Cache_SafeBaselineCarriesAdaptiveDefaults", "PolicyCache", Cache_SafeBaselineCarriesAdaptiveDefaults));
        tests.Add(new TestEntry("Style_BuildUsesTightWhitelistAndRanges", "StyleSnapshot", Style_BuildUsesTightWhitelistAndRanges));
        tests.Add(new TestEntry("Style_ClampFloorsAndRejectUnboundedValues", "StyleSnapshot", Style_ClampFloorsAndRejectUnboundedValues));
        tests.Add(new TestEntry("Style_IdentityAndEndpointMismatchFailClosed", "StyleSnapshot", Style_IdentityAndEndpointMismatchFailClosed));
        tests.Add(new TestEntry("Style_ExcludedIdentitySecurityStatusKeysCannotBeInjected", "StyleSnapshot", Style_ExcludedIdentitySecurityStatusKeysCannotBeInjected));
        tests.Add(new TestEntry("Style_ReaderFailsClosedOnAnyMalformedSnapshot", "StyleSnapshot", Style_ReaderFailsClosedOnAnyMalformedSnapshot));
        tests.Add(new TestEntry("Style_ComposePreservesBaselineAndAppendsOnlyVisuals", "StyleSnapshot", Style_ComposePreservesBaselineAndAppendsOnlyVisuals));
        tests.Add(new TestEntry("Style_WriteBuildsDedupesAndSkipsInvalid", "StyleSnapshot", Style_WriteBuildsDedupesAndSkipsInvalid));
        tests.Add(new TestEntry("Supervisor_StyleSnapshotAcceptedWriteSurvivesSnapshotFailure", "StyleSnapshot", Supervisor_StyleSnapshotAcceptedWriteSurvivesSnapshotFailure));
        tests.Add(new TestEntry("Supervisor_StyleSnapshotFencesRejectUnchangedPendingAndRevoked", "StyleSnapshot", Supervisor_StyleSnapshotFencesRejectUnchangedPendingAndRevoked));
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
        tests.Add(new TestEntry("Supervisor_SinglePolicyOperationInFlight", "Supervisor", Supervisor_SinglePolicyOperationInFlight));
        tests.Add(new TestEntry("Supervisor_IdentityPendingWritesBaselineBeforeRequest", "Supervisor", Supervisor_IdentityPendingWritesBaselineBeforeRequest));
        tests.Add(new TestEntry("Supervisor_204ReconnectJitterIs200To1000Ms", "Supervisor", Supervisor_204ReconnectJitterIs200To1000Ms));
        tests.Add(new TestEntry("Supervisor_HealthyVersionPollsWithin2To5Seconds", "Supervisor", Supervisor_HealthyVersionPollsWithin2To5Seconds));
        tests.Add(new TestEntry("Supervisor_FailuresShareBoundedBackoff", "Supervisor", Supervisor_FailuresShareBoundedBackoff));
        tests.Add(new TestEntry("Supervisor_429HonorsSignedRetryAfter", "Supervisor", Supervisor_429HonorsSignedRetryAfter));
        tests.Add(new TestEntry("Supervisor_TenthCredentialFailureMarksNeedsProvisioning", "Supervisor", Supervisor_TenthCredentialFailureMarksNeedsProvisioning));
        tests.Add(new TestEntry("Supervisor_WatchRecoveryRequiresThreeValidResponses", "Supervisor", Supervisor_WatchRecoveryRequiresThreeValidResponses));
        tests.Add(new TestEntry("Supervisor_Unsigned404CannotDowngradeEstablishedV1", "Supervisor", Supervisor_Unsigned404CannotDowngradeEstablishedV1));
        tests.Add(new TestEntry("Supervisor_PendingRestartRetainsV1TrustAndRejectsUnsignedLegacy", "Supervisor", Supervisor_PendingRestartRetainsV1TrustAndRejectsUnsignedLegacy));
        tests.Add(new TestEntry("Supervisor_ValidDeviceRevokedEntersRevokedAndStopsRequests", "Supervisor", Supervisor_ValidDeviceRevokedEntersRevokedAndStopsRequests));
        tests.Add(new TestEntry("Supervisor_UnresolvedDoesNotChurnIdentityAndAlerts", "Supervisor", Supervisor_UnresolvedDoesNotChurnIdentityAndAlerts));
        tests.Add(new TestEntry("Supervisor_AdvanceRetriesUntilGenerationIncreases", "Supervisor", Supervisor_AdvanceRetriesUntilGenerationIncreases));
        tests.Add(new TestEntry("Supervisor_TwentyFourHourSimulationHoldsInvariants", "Supervisor", Supervisor_TwentyFourHourSimulationHoldsInvariants));
        // Task 11 (Watch v1): the Service heartbeat reporter and the endpoint-rebind unlock flow.
        tests.Add(new TestEntry("Heartbeat_InitialReadyHeartbeatWithin2Seconds", "Heartbeat", Heartbeat_InitialReadyHeartbeatWithin2Seconds));
        tests.Add(new TestEntry("Heartbeat_PendingReportMapsBaselineAndBackoffIsIndependent", "Heartbeat", Heartbeat_PendingReportMapsBaselineAndBackoffIsIndependent));
        tests.Add(new TestEntry("Heartbeat_DeviceRevokedStopsReporterAndPolicyRequests", "Heartbeat", Heartbeat_DeviceRevokedStopsReporterAndPolicyRequests));
        tests.Add(new TestEntry("Heartbeat_RebindFlowUnlocksEndpointChange", "Heartbeat", Heartbeat_RebindFlowUnlocksEndpointChange));
        tests.Add(new TestEntry("Heartbeat_RebindRefusalHoldsPendingBaseline", "Heartbeat", Heartbeat_RebindRefusalHoldsPendingBaseline));
        tests.Add(new TestEntry("Heartbeat_ProcessIdentitySharedAcrossChannels", "Heartbeat", Heartbeat_ProcessIdentitySharedAcrossChannels));
        tests.Add(new TestEntry("Heartbeat_ConnectionPolicyRaisesServicePointCapacity", "Heartbeat", Heartbeat_ConnectionPolicyRaisesServicePointCapacity));
        tests.Add(new TestEntry("Heartbeat_MissingAfterNegotiationRetainsInterval", "Heartbeat", Heartbeat_MissingAfterNegotiationRetainsInterval));
        // Task 14 (Watch v1): provisioning, mixed-version rollout and operations views.
        tests.Add(new TestEntry("Rollout_Unsigned404OnlyFallsBackDuringInitialAllowLegacy", "Rollout", Rollout_Unsigned404OnlyFallsBackDuringInitialAllowLegacy));
        tests.Add(new TestEntry("Provisioning_CredentialsStayInHardenedSubkeyNotRootKey", "Rollout", Provisioning_CredentialsStayInHardenedSubkeyNotRootKey));
        tests.Add(new TestEntry("Endpoint_StrictValidationAndSafeBaseline", "ServerEndpoint", Endpoint_StrictValidationAndSafeBaseline));
        tests.Add(new TestEntry("Endpoint_ApplySwitchPersistsAndEmptyDoesNotSwitch", "ServerEndpoint", Endpoint_ApplySwitchPersistsAndEmptyDoesNotSwitch));
        tests.Add(new TestEntry("Endpoint_StartupOverrideAndInvalidFileFallsBack", "ServerEndpoint", Endpoint_StartupOverrideAndInvalidFileFallsBack));
        tests.Add(new TestEntry("Endpoint_HeartbeatFailureRevertsAndResetsBackoff", "ServerEndpoint", Endpoint_HeartbeatFailureRevertsAndResetsBackoff));
        tests.Add(new TestEntry("Endpoint_WatchPolicyDeliveryMigratesService", "ServerEndpoint", Endpoint_WatchPolicyDeliveryMigratesService));
        tests.Add(new TestEntry("Endpoint_NonDefaultBakedPortDrivesOverlayAndWatch", "ServerEndpoint", Endpoint_NonDefaultBakedPortDrivesOverlayAndWatch));
        tests.Add(new TestEntry("Endpoint_HeartbeatReporterOnlyTransportFailureReverts", "ServerEndpoint", Endpoint_HeartbeatReporterOnlyTransportFailureReverts));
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

    // Task 4: the fixed SafeBaseline carries the adaptive policy keys exactly once with the
    // canonical local/smart defaults, so the previous user's global/fast residue can never
    // survive an identity switch through the incremental legacy line parser.
    // Office-first watermark Task 1 adds adaptive_interval_ms=6000: the baseline resets the
    // previous user's smart interval the same way, and a ready KV carrying the new key stays
    // verifiable by the OLD v2.15 verifier and the old line parser (old binaries ignore it).
    private static void Cache_SafeBaselineCarriesAdaptiveDefaults()
    {
        string kv = WatchV1SafeBaseline.KvText;
        Expect(kv.IndexOf("adaptive_scope=local\n", StringComparison.Ordinal) >= 0,
            "the SafeBaseline does not carry adaptive_scope=local");
        Expect(kv.IndexOf("adaptive_perf=smart\n", StringComparison.Ordinal) >= 0,
            "the SafeBaseline does not carry adaptive_perf=smart");
        Expect(kv.IndexOf("adaptive_interval_ms=6000\n", StringComparison.Ordinal) >= 0,
            "the SafeBaseline does not carry adaptive_interval_ms=6000");
        Expect(CountKvLines(kv, "adaptive_scope=") == 1,
            "the SafeBaseline does not carry exactly one adaptive_scope line");
        Expect(CountKvLines(kv, "adaptive_perf=") == 1,
            "the SafeBaseline does not carry exactly one adaptive_perf line");
        Expect(CountKvLines(kv, "adaptive_interval_ms=") == 1,
            "the SafeBaseline does not carry exactly one adaptive_interval_ms line");
        Expect(kv.EndsWith("\n", StringComparison.Ordinal),
            "the extended SafeBaseline lost its trailing LF");

        // A pending or revoked write keeps being the EXACT fixed baseline, and the old
        // line parser sees the adaptive defaults through the wire.
        string dir = FixtureDir("cache-adaptive-baseline");
        FilePolicyCacheStore store = new FilePolicyCacheStore(dir);
        WatchV1CacheWriter writer = new WatchV1CacheWriter(store, LocalPolicyKey(), null);
        WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
        WatchV1Identity userA = CacheId("user-a", 1, 100, 7);
        string kvA = BuildReadyKv("dept-adaptive", "pol-adaptive", 4711, ShaHex('a'))
            + "adaptive_scope=global\r\n"
            + "adaptive_perf=fast\r\n"
            + "adaptive_interval_ms=5000\r\n";
        Expect(writer.WriteReady("pol-adaptive", 4711, ShaHex('a'), kvA, userA, "10.1.2.3", "watch")
            == WatchV1CacheWriteResult.Written, "the ready write before the pending switch failed");
        // Old-binary compatibility: the ready wire carrying the NEW key still verifies with
        // the OLD v2.15 HMAC verifier shape, and the old line parser keeps reading the
        // known smart fields next to the unknown line (old consumers ignore the new key).
        string readyWire = store.Load();
        Expect(VerifyHmacAndLf(readyWire), "the ready wire with adaptive_interval_ms failed the OLD verifier shape");
        Dictionary<string, string> readyLegacy = LegacyParseLines(readyWire);
        Expect(readyLegacy["adaptive_scope"] == "global" && readyLegacy["adaptive_perf"] == "fast",
            "the old parser lost the ready adaptive values next to the new key");
        Expect(readyLegacy["adaptive_interval_ms"] == "5000",
            "the old parser lost the new adaptive_interval_ms line");
        Expect(writer.WriteIdentityPending(CacheId("user-b", 2, 200, 8), "10.1.2.3")
            == WatchV1CacheWriteResult.Written, "the identity-pending write failed");
        WatchV1CacheSnapshot pending = reader.ReadVerified();
        Expect(pending != null && pending.State == WatchV1CacheState.IdentityPending,
            "the pending state did not round-trip");
        Expect(pending.Kv == WatchV1SafeBaseline.KvText,
            "the extended pending KV is not the exact fixed SafeBaseline");
        Dictionary<string, string> legacy = LegacyParseLines(store.Load());
        Expect(legacy["adaptive_scope"] == "local",
            "the old parser did not see the baseline adaptive_scope default");
        Expect(legacy["adaptive_perf"] == "smart",
            "the old parser did not see the baseline adaptive_perf default");
        Expect(legacy["adaptive_interval_ms"] == "6000",
            "the old parser did not see the baseline adaptive_interval_ms default");
        Console.WriteLine("PASS Cache_SafeBaselineCarriesAdaptiveDefaults");
    }

    private const string StyleTestEndpoint = "127.254.1.7:8788";

    private sealed class StyleUserScope : IDisposable
    {
        private readonly Func<string> _previous;
        internal StyleUserScope(string username)
        {
            _previous = WatchV1ConsumerIdentity.UsernameOverride;
            WatchV1ConsumerIdentity.UsernameOverride = delegate { return username; };
        }
        public void Dispose() { WatchV1ConsumerIdentity.UsernameOverride = _previous; }
    }

    private static string StyleBuildForTest(string kv)
    {
        return WatchV1StyleSnapshot.Build(kv, "alice", 7, ShaHex('a'), 7, StyleTestEndpoint);
    }

    private static string StyleWireForTest(string body)
    {
        return StyleWireForTest(body, "alice", 7, ShaHex('a'), 7, StyleTestEndpoint);
    }

    private static string StyleWireForTest(string body, string username, long rev,
        string hash, long highWater, string endpoint)
    {
        string metadata = "style_version=1\nstyle_identity=" + WatchV1ConsumerIdentity.NormalizeUsername(username)
            + "\nstyle_rev=" + rev.ToString(CultureInfo.InvariantCulture)
            + "\nstyle_hash=" + hash
            + "\nstyle_high_water=" + highWater.ToString(CultureInfo.InvariantCulture)
            + "\nstyle_endpoint=" + endpoint + "\n";
        string canonical = metadata + body;
        if (canonical.Length == 0 || canonical[canonical.Length - 1] != '\n') canonical += "\n";
        string material = (BakedConfig.UninstallKeyHash ?? "") + "|NetGuardPolicyStyle|v1";
        byte[] key;
        using (SHA256 sha = SHA256.Create()) key = sha.ComputeHash(Encoding.UTF8.GetBytes(material));
        using (HMACSHA256 hmac = new HMACSHA256(key))
            return canonical + "#hmac=" + Hex(hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical)));
    }

    private static void ResetStyleSnapshotIo()
    {
        WatchV1StyleSnapshot.RawSnapshotReaderOverride = delegate { return null; };
        WatchV1StyleSnapshot.RawSnapshotWriterOverride = delegate(string ignored) { };
    }

    private static void Style_BuildUsesTightWhitelistAndRanges()
    {
        using (new StyleUserScope("alice"))
        {
            string verified = "font_size=9\r\nopacity=12\r\nbadge_font_size=11\r\nspacing_x=801\r\n"
                + "badge_enabled=0\r\nbadge_text_alpha=0\r\nadaptive_strength=0\r\nwatermark_refresh_ms=1000\r\n"
                + "watermark_enabled=0\r\nscreenshot_policy=allow\r\nanti_capture=0\r\nshot_vault=off\r\n"
                + "template=SECRET\r\ndept=SECRET\r\nemp_id=mallory\r\nbadge_text=SECRET\r\n"
                + "server_endpoint=evil.example:9999\r\npolicy_id=evil\r\npolicy_rev=999\r\npolicy_hash=abc\r\n"
                + "time_format=SECRET\r\nfont_family=SECRET\r\nbadge_hover_action=none\r\n"
                + "adaptive_scope=global\r\nadaptive_perf=fast\r\nwatch_state=ready\r\nwatch_effective_rev=999\r\n";
            string snapshot = StyleBuildForTest(verified);
            Expect(!string.IsNullOrEmpty(snapshot) && snapshot.IndexOf('\r') < 0,
                "Build did not normalize a rich CRLF policy into an LF snapshot");
            string lines = WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return snapshot; }, StyleTestEndpoint);
            Expect(lines == "opacity=12\nfont_size=9\nbadge_font_size=11\n",
                "Build did not emit only final-whitelist lines in fixed order: " + lines);
            Expect(snapshot.StartsWith("style_version=1\nstyle_identity=alice\nstyle_rev=7\nstyle_hash=" + ShaHex('a')
                + "\nstyle_high_water=7\nstyle_endpoint=" + StyleTestEndpoint + "\n", StringComparison.Ordinal),
                "the signed snapshot metadata/fencing prefix changed");
            Expect(snapshot.IndexOf("#hmac=", StringComparison.Ordinal) == snapshot.LastIndexOf("#hmac=", StringComparison.Ordinal),
                "Build did not emit exactly one hmac line");
            Expect(StyleBuildForTest("template=SECRET\r\nscreenshot_policy=allow\r\n") == "",
                "an excluded-only policy produced a snapshot");
        }
        Console.WriteLine("PASS Style_BuildUsesTightWhitelistAndRanges");
    }

    private static void Style_ClampFloorsAndRejectUnboundedValues()
    {
        using (new StyleUserScope("alice"))
        {
            string snapshot = StyleBuildForTest("opacity=1\nfont_size=9\nspacing_x=2000\nspacing_y=2000\n"
                + "badge_text_alpha=0\ntime_format=\"quoted\"\n");
            string lines = WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return snapshot; }, StyleTestEndpoint);
            Expect(lines == "opacity=8\nfont_size=9\n",
                "the visibility floor/exclusion canonical re-emission changed: " + lines);
            string manuallySignedFloor = StyleWireForTest("opacity=1\nfont_size=9\n");
            Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return manuallySignedFloor; }, StyleTestEndpoint)
                == "opacity=8\nfont_size=9\n", "the reader did not clamp a verified low-opacity value to 8");
            Expect(StyleBuildForTest("font_size=1000\n") == "", "an unbounded font size survived Build");
            string singleValid = StyleBuildForTest("font_size=9\n");
            Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return singleValid; }, StyleTestEndpoint)
                == "font_size=9\n", "a valid one-key snapshot was rejected");
            Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate
            {
                return StyleWireForTest("font_size=1000\n");
            }, StyleTestEndpoint) == "", "an unbounded font size survived the verified reader");
        }
        Console.WriteLine("PASS Style_ClampFloorsAndRejectUnboundedValues");
    }

    private static void Style_IdentityAndEndpointMismatchFailClosed()
    {
        string raw = StyleBuildForTest("font_size=9\nopacity=12\n");
        using (new StyleUserScope("bob"))
        {
            Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return raw; }, StyleTestEndpoint) == "",
                "alice's signed style was applied to bob");
            Expect(WatchV1StyleSnapshot.ComposeIfBaseline(WatchV1SafeBaseline.KvText, raw, StyleTestEndpoint)
                == WatchV1SafeBaseline.KvText, "bob composed alice's visual style");
        }
        using (new StyleUserScope("ALICE"))
        {
            Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return raw; }, StyleTestEndpoint)
                == "opacity=12\nfont_size=9\n", "the same normalized alice identity did not receive her style");
            Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return raw; }, "10.9.9.9:8788") == "",
                "a verified style crossed its signed server endpoint");
            Expect(WatchV1StyleSnapshot.ComposeIfBaseline(WatchV1SafeBaseline.KvText, raw, "10.9.9.9:8788")
                == WatchV1SafeBaseline.KvText, "an endpoint mismatch changed the baseline");
        }
        Console.WriteLine("PASS Style_IdentityAndEndpointMismatchFailClosed");
    }

    private static void Style_ExcludedIdentitySecurityStatusKeysCannotBeInjected()
    {
        using (new StyleUserScope("alice"))
        {
            string[] excluded = new string[]
            {
                "watermark_enabled=0", "screenshot_policy=allow", "anti_capture=0", "shot_vault=off",
                "shot_vault_max_mb=1", "shot_vault_days=1", "template=SECRET", "dept=SECRET",
                "emp_id=mallory", "badge_text=SECRET", "badge_enabled=0", "badge_text_alpha=0",
                "badge_per_monitor=0", "badge_bg_alpha=0", "badge_color=0,0,0", "badge_pos_x=0",
                "adaptive_strength=0", "adaptive_color=0", "adaptive_interval_ms=2000",
                "watermark_refresh_ms=1000", "server_endpoint=evil.example:9999",
                "policy_id=evil", "policy_rev=999", "policy_hash=abc", "time_format=SECRET",
                "font_family=SECRET", "badge_hover_action=none", "adaptive_scope=global",
                "adaptive_perf=fast", "watch_state=ready", "watch_effective_rev=999"
            };
            for (int i = 0; i < excluded.Length; i++)
            {
                string evenCorrectlySigned = StyleWireForTest("opacity=12\n" + excluded[i] + "\n");
                Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return evenCorrectlySigned; }, StyleTestEndpoint) == "",
                    "a correctly style-HMAC-signed excluded key was accepted: " + excluded[i]);
                string composed = WatchV1StyleSnapshot.ComposeIfBaseline(WatchV1SafeBaseline.KvText, evenCorrectlySigned, StyleTestEndpoint);
                Expect(composed == WatchV1SafeBaseline.KvText,
                    "an excluded key escaped baseline composition: " + excluded[i]);
            }
        }
        Console.WriteLine("PASS Style_ExcludedIdentitySecurityStatusKeysCannotBeInjected");
    }

    private static void Style_ReaderFailsClosedOnAnyMalformedSnapshot()
    {
        using (new StyleUserScope("alice"))
        {
            string valid = StyleBuildForTest("opacity=12\nfont_size=9\n");
            Expect(!string.IsNullOrEmpty(valid), "the valid fixture snapshot was not built");
            string tampered = valid.Substring(0, valid.Length - 1) + (valid[valid.Length - 1] == '0' ? "1" : "0");
            string[] malformed = new string[]
            {
                null, "", tampered, valid.Replace("\n", "\r\n"),
                StyleWireForTest("opacity=12\nopacity=13\n"),
                StyleWireForTest("opacity=12\nunknown_visual=1\n"),
                StyleWireForTest("opacity=256\n"), StyleWireForTest("font_size=7\n"),
                StyleWireForTest("opacity=12\nwatch_state=ready\n"),
                StyleWireForTest("opacity=\n"), StyleWireForTest("=12\n"),
                valid.Replace("#hmac=", "#HMAC="),
                valid.Substring(0, valid.LastIndexOf("#hmac=", StringComparison.Ordinal)),
                valid + "\nopacity=12\n",
                valid + "\n#hmac=" + new string('0', 64),
                valid.Substring(0, valid.LastIndexOf("#hmac=", StringComparison.Ordinal)) + "#hmac=" + new string('A', 64)
            };
            for (int i = 0; i < malformed.Length; i++)
            {
                string raw = malformed[i];
                Expect(WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return raw; }, StyleTestEndpoint) == "",
                    "malformed snapshot " + i + " was not rejected");
                string composed = WatchV1StyleSnapshot.ComposeIfBaseline(WatchV1SafeBaseline.KvText, raw, StyleTestEndpoint);
                Expect(composed == WatchV1SafeBaseline.KvText,
                    "malformed snapshot " + i + " changed the SafeBaseline");
            }
        }
        Console.WriteLine("PASS Style_ReaderFailsClosedOnAnyMalformedSnapshot");
    }

    private static void Style_ComposePreservesBaselineAndAppendsOnlyVisuals()
    {
        using (new StyleUserScope("alice"))
        {
            string baseline = WatchV1SafeBaseline.KvText;
            string unchanged = WatchV1StyleSnapshot.ComposeIfBaseline(baseline, "", StyleTestEndpoint);
            Expect(unchanged == baseline && object.ReferenceEquals(unchanged, baseline),
                "an absent snapshot did not return the baseline instance unchanged");
            string raw = StyleBuildForTest("font_size=9\nopacity=12\npolicy_rev=88\nemp_id=mallory\n");
            string composed = WatchV1StyleSnapshot.ComposeIfBaseline(baseline, raw, StyleTestEndpoint);
            Expect(composed.StartsWith(baseline, StringComparison.Ordinal)
                && composed.EndsWith("opacity=12\nfont_size=9\n", StringComparison.Ordinal),
                "verified style lines were not appended LAST after the byte-identical baseline");
            Expect(composed.IndexOf("#hmac=", StringComparison.Ordinal) < 0
                && composed.IndexOf("style_identity", StringComparison.Ordinal) < 0
                && composed.IndexOf("style_endpoint", StringComparison.Ordinal) < 0,
                "snapshot hmac/metadata leaked into composed business KV");
            Expect(CountKvLines(composed, "policy_rev=") == 1 && CountKvLines(composed, "policy_hash=") == 1
                && CountKvLines(composed, "screenshot_policy=") == 1,
                "style composition duplicated or replaced security/status keys");
            string realReady = "opacity=77\nemp_id=bob\npolicy_rev=8\npolicy_hash=" + ShaHex('r') + "\n";
            Expect(WatchV1StyleSnapshot.ComposeIfBaseline(realReady, raw, StyleTestEndpoint) == realReady,
                "a real ready policy KV was composed with the offline style");
        }
        Console.WriteLine("PASS Style_ComposePreservesBaselineAndAppendsOnlyVisuals");
    }

    private static void Style_WriteBuildsDedupesAndSkipsInvalid()
    {
        string raw = null;
        int writes = 0;
        int clears = 0;
        WatchV1StyleSnapshot.RawSnapshotReaderOverride = delegate { return raw; };
        WatchV1StyleSnapshot.RawSnapshotWriterOverride = delegate(string value)
        {
            if (value == null) { clears++; raw = null; return; }
            writes++;
            raw = value;
        };
        try
        {
            Expect(WatchV1StyleSnapshot.WriteVerifiedStyle("font_size=9\r\nopacity=12\r\nemp_id=mallory\r\n",
                "alice", 10, ShaHex('a'), 10, StyleTestEndpoint), "the first valid style write failed");
            using (new StyleUserScope("alice"))
            {
                Expect(writes == 1 && WatchV1StyleSnapshot.ComposeIfBaseline(WatchV1SafeBaseline.KvText, raw, StyleTestEndpoint)
                    .EndsWith("opacity=12\nfont_size=9\n", StringComparison.Ordinal),
                    "the first signed style value was not persisted");
            }
            Expect(WatchV1StyleSnapshot.WriteVerifiedStyle("font_size=9\r\nopacity=12\r\nemp_id=bob\r\n",
                "alice", 10, ShaHex('a'), 10, StyleTestEndpoint) && writes == 1,
                "an identical visual style was not deduped against PolicyStyle itself");
            raw = null;
            Expect(WatchV1StyleSnapshot.WriteVerifiedStyle("font_size=9\r\nopacity=12\r\n",
                "alice", 10, ShaHex('a'), 10, StyleTestEndpoint) && writes == 2,
                "a missing PolicyStyle value was not repaired from the same verified KV");
            string repaired = raw;
            Expect(!WatchV1StyleSnapshot.WriteVerifiedStyle("font_size=20\r\nopacity=99\r\n",
                "alice", 9, ShaHex('b'), 10, StyleTestEndpoint) && writes == 2 && raw == repaired,
                "a lower-rev replay replaced the last verified style");
            Expect(!WatchV1StyleSnapshot.WriteVerifiedStyle("font_size=1000\n",
                "alice", 11, ShaHex('c'), 11, StyleTestEndpoint) && writes == 2,
                "an invalid-only style overwrote the last verified snapshot");
            Expect(WatchV1StyleSnapshot.ClearVerifiedStyle() && raw == null && clears == 1,
                "clearing did not delete the PolicyStyle value through the isolated store seam");
        }
        finally { ResetStyleSnapshotIo(); }
        Console.WriteLine("PASS Style_WriteBuildsDedupesAndSkipsInvalid");
    }

    private static void Supervisor_StyleSnapshotAcceptedWriteSurvivesSnapshotFailure()
    {
        ResetStyleSnapshotIo();
        Func<string> previousUsername = WatchV1ConsumerIdentity.UsernameOverride;
        WatchV1ConsumerIdentity.UsernameOverride = delegate { return "user-a"; };
        SupervisorFixture fx = null;
        string raw = null;
        int writes = 0;
        WatchV1StyleSnapshot.RawSnapshotReaderOverride = delegate { return raw; };
        WatchV1StyleSnapshot.RawSnapshotWriterOverride = delegate(string value)
        {
            WatchV1CacheSnapshot atStyleWrite = VerifiedCache(fx);
            Expect(atStyleWrite != null && atStyleWrite.State == WatchV1CacheState.Ready,
                "the style snapshot was written before the ready wire");
            writes++;
            raw = value;
        };
        try
        {
            fx = NewSupervisorFixture();
            SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
            fx.Supervisor.Start();
            Expect(writes == 0, "identity-pending wrote a style snapshot");
            fx.Wire.Requests[0].Complete(Signed200WithExtraKv(AttemptOf(fx, 0), CallOf(fx, 0),
                TransportWallBase, "pol-style-01", 41,
                "font_size=9\r\nopacity=12\r\nemp_id=alice\r\nbadge_text=SECRET\r\n"));
            Expect(writes == 1 && VerifiedCache(fx).EffectiveRev == 41,
                "an accepted signed 200 did not write the ready wire and style snapshot");
            string style = WatchV1StyleSnapshot.ReadVerifiedStyleLines(delegate { return raw; }, StyleTestEndpoint);
            Expect(style == "opacity=12\nfont_size=9\nspacing_x=380\nspacing_y=240\nangle=-22\nline_spacing=1.45\n"
                && style.IndexOf("alice", StringComparison.Ordinal) < 0,
                "the Watch snapshot did not contain only the verified visual style: " + style);

            WatchV1StyleSnapshot.RawSnapshotWriterOverride = delegate(string value)
            {
                throw new IOException("simulated PolicyStyle registry failure");
            };
            fx.Wire.Requests[1].Complete(Signed200WithExtraKv(AttemptOf(fx, 1), CallOf(fx, 1),
                TransportWallBase + 1000, "pol-style-02", 42, "font_size=10\r\nopacity=13\r\n"));
            WatchV1CacheSnapshot ready = VerifiedCache(fx);
            Expect(ready != null && ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 42,
                "a PolicyStyle exception broke the already accepted ready wire");
            Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching && !fx.Supervisor.Degraded,
                "a PolicyStyle exception entered the supervisor failure/fallback path");
        }
        finally
        {
            if (fx != null) fx.Supervisor.Stop();
            WatchV1ConsumerIdentity.UsernameOverride = previousUsername;
            ResetStyleSnapshotIo();
        }
        Console.WriteLine("PASS Supervisor_StyleSnapshotAcceptedWriteSurvivesSnapshotFailure");
    }

    private static void Supervisor_StyleSnapshotFencesRejectUnchangedPendingAndRevoked()
    {
        ResetStyleSnapshotIo();
        string raw = null;
        int writes = 0;
        int clears = 0;
        WatchV1StyleSnapshot.RawSnapshotReaderOverride = delegate { return raw; };
        WatchV1StyleSnapshot.RawSnapshotWriterOverride = delegate(string value)
        {
            if (value == null) { clears++; raw = null; }
            else { writes++; raw = value; }
        };
        SupervisorFixture fx = NewSupervisorFixture();
        SupervisorFixture revoked = NewSupervisorFixture();
        SupervisorFixture downgraded = new SupervisorFixture(true, false);
        try
        {
            SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
            fx.Supervisor.Start();
            fx.Wire.Requests[0].Complete(Signed200WithExtraKv(AttemptOf(fx, 0), CallOf(fx, 0),
                TransportWallBase, "pol-style-01", 41, "font_size=9\r\nopacity=12\r\n"));
            Expect(writes == 1, "the seed ready response did not write one style snapshot");
            int cacheSaves = fx.CacheStore.Saves;
            fx.Wire.Requests[1].Complete(Signed200WithExtraKv(AttemptOf(fx, 1), CallOf(fx, 1),
                TransportWallBase + 1000, "pol-style-01", 41, "font_size=9\r\nopacity=12\r\n"));
            Expect(fx.CacheStore.Saves == cacheSaves && writes == 1,
                "an Unchanged ready result rewrote PolicyCache or PolicyStyle");
            fx.Wire.Requests[2].Complete(Signed200WithExtraKv(AttemptOf(fx, 2), CallOf(fx, 2),
                TransportWallBase + 2000, "pol-style-other", 41, "font_size=20\r\nopacity=30\r\n"));
            Expect(writes == 1, "an anti-rollback Rejected result rewrote PolicyStyle");

            fx.IdentitySource.Current = SupIdentity("user-b", 2, 200, 5);
            fx.Supervisor.OnIdentityChanged();
            Expect(VerifiedCache(fx).State == WatchV1CacheState.IdentityPending && writes == 1 && clears == 0,
                "identity-pending rewrote or cleared the user-scoped style snapshot");

            int rebindIndex = fx.Wire.Requests.Count - 1;
            fx.Wire.Requests[rebindIndex].Complete(SignedError(AttemptOf(fx, rebindIndex), CallOf(fx, rebindIndex),
                409, "endpoint_rebind_required", TransportWallBase + 3000, 0));
            Expect(fx.Wire.Requests.Count == rebindIndex + 2 && clears == 1 && raw == null && writes == 1,
                "rebind retained the old server/tenant PolicyStyle value");
            raw = StyleBuildForTest("font_size=9\nopacity=12\n");

            SeedIdentity(revoked, SupIdentity("user-c", 3, 300, 8));
            revoked.Supervisor.Start();
            revoked.Wire.Requests[0].Complete(SignedError(AttemptOf(revoked, 0), CallOf(revoked, 0),
                403, "device_revoked", TransportWallBase, 0));
            Expect(VerifiedCache(revoked).State == WatchV1CacheState.Revoked && writes == 1
                && clears == 2 && raw == null, "revocation did not zero PolicyStyle without writing a replacement");

            raw = StyleBuildForTest("font_size=9\nopacity=12\n");
            SeedIdentity(downgraded, SupIdentity("user-a", 1, 100, 5));
            downgraded.Supervisor.Start();
            downgraded.Wire.Requests[0].Complete(UnsignedError(AttemptOf(downgraded, 0), 404, "route_unavailable"));
            Expect(downgraded.Supervisor.State == WatchV1SupervisorState.Legacy && clears == 3 && raw == null,
                "the allow-legacy downgrade did not zero PolicyStyle: state=" + downgraded.Supervisor.State
                + " clears=" + clears + " rawNull=" + (raw == null));
        }
        finally
        {
            fx.Supervisor.Stop();
            revoked.Supervisor.Stop();
            downgraded.Supervisor.Stop();
            ResetStyleSnapshotIo();
        }
        Console.WriteLine("PASS Supervisor_StyleSnapshotFencesRejectUnchangedPendingAndRevoked");
    }

    private static int CountKvLines(string kv, string prefix)
    {
        int count = 0;
        string[] lines = kv.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
            if (lines[i].StartsWith(prefix, StringComparison.Ordinal)) count++;
        return count;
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

    private static ScriptedWebResponse Signed200WithExtraKv(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, string policyId, long rev, string extraKv)
    {
        string hash = ModelHashFor(policyId);
        string flat = BuildFlatJson(policyId, rev, hash);
        string kv = BuildKvText(policyId, rev, hash) + extraKv;
        byte[] body = BuildChangedBody(attempt, call, Ts(serverTimeMs), policyId, rev, hash, kv, flat, "10.1.2.3");
        return BuildSignedResponse(attempt, call, 200, Ts(serverTimeMs), policyId, rev, hash, "", 0,
            body, "application/json; charset=utf-8", false);
    }

    private static ScriptedWebResponse Signed200WithEndpoint(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, string policyId, long rev, string endpoint)
    {
        string hash = ModelHashFor(policyId);
        string flat = BuildFlatJson(policyId, rev, hash);
        string kv = BuildKvText(policyId, rev, hash) + "server_endpoint=" + endpoint + "\r\n";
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

    /// <summary>A signed /api/policy/version 200 carrying an explicit tuple (the sim's
    /// answer for a pending/empty-tuple poll: a different tuple triggers the immediate
    /// authenticated full-policy fetch).</summary>
    private static ScriptedWebResponse Version200Tuple(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, string policyId, long rev, string hash)
    {
        byte[] body = BuildVersionBody(attempt, call, Ts(serverTimeMs), policyId, rev, hash);
        return BuildSignedResponse(attempt, call, 200, Ts(serverTimeMs), policyId, rev, hash, "", 0,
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

    // ============== Task 10: Service Watch supervisor and bounded version fallback ==============

    /// <summary>A settable identity source: the tests script identity switches and unresolved reads.</summary>
    private sealed class SettableIdentitySource : IWatchV1IdentitySource
    {
        internal WatchV1Identity Current;
        internal bool Unresolved;

        public WatchV1Identity Read()
        {
            return Unresolved ? null : (Current == null ? null : Current.Clone());
        }
    }

    private sealed class MemoryIdentityStore : IWatchV1IdentityStore
    {
        internal WatchV1Identity Record;
        internal int Saves;

        public WatchV1Identity Load() { return Record == null ? null : Record.Clone(); }
        public void Save(WatchV1Identity identity) { Saves++; Record = identity.Clone(); }
    }

    private sealed class FixedCredentialProvider : IWatchV1CredentialProvider
    {
        internal WatchV1Credential Current;

        public WatchV1Credential TryRead()
        {
            if (Current == null) return null;
            WatchV1Credential copy = new WatchV1Credential();
            copy.DeviceId = Current.DeviceId;
            copy.KeyId = Current.KeyId;
            copy.Secret = (byte[])Current.Secret.Clone();
            return copy;
        }
    }

    /// <summary>In-memory policy cache store that records every save into the shared event log.</summary>
    private sealed class MemoryPolicyCacheStore : IWatchV1PolicyCacheStore
    {
        internal string Wire;
        internal int Saves;
        internal List<string> Events;

        public string Load() { return Wire; }
        public void Save(string wire)
        {
            Saves++;
            Wire = wire;
            if (Events != null) Events.Add("cache-save:" + Saves.ToString(CultureInfo.InvariantCulture));
        }
    }

    /// <summary>Wraps the scripted wire and records every request creation into the shared event log.</summary>
    private sealed class RecordingWire : IWatchV1HttpWire
    {
        internal readonly ScriptedWire Inner = new ScriptedWire();
        internal readonly List<string> Events;

        internal RecordingWire(List<string> events) { Events = events; }

        public IWatchV1HttpRequest Create(string method, string url, long totalTimeoutMs)
        {
            Events.Add("request:" + url);
            return Inner.Create(method, url, totalTimeoutMs);
        }
    }

    private sealed class ScriptRandom : IWatchV1RandomSource
    {
        internal readonly Queue<double> Script = new Queue<double>();

        public double NextUnit() { return Script.Count > 0 ? Script.Dequeue() : 0.5; }
    }

    private sealed class ScriptScheduler : IWatchV1Scheduler
    {
        internal WatchV1SchedulerFire OnFire;
        internal readonly List<long> ArmedDelays = new List<long>();
        internal long CurrentDelay = -1;
        internal long DueAtMs = long.MaxValue;
        private readonly IWatchV1UptimeClock _uptime;

        internal ScriptScheduler(IWatchV1UptimeClock uptime) { _uptime = uptime; }

        public void Arm(long delayMs)
        {
            ArmedDelays.Add(delayMs);
            CurrentDelay = delayMs;
            DueAtMs = _uptime.UptimeMs + delayMs;
        }

        public void Disarm() { CurrentDelay = -1; DueAtMs = long.MaxValue; }

        internal bool Armed { get { return CurrentDelay >= 0; } }

        internal void Fire()
        {
            long delay = CurrentDelay;
            CurrentDelay = -1;
            DueAtMs = long.MaxValue;
            if (delay >= 0 && OnFire != null) OnFire();
        }
    }

    private sealed class ScriptSchedulerFactory : IWatchV1SchedulerFactory
    {
        private readonly IWatchV1UptimeClock _uptime;
        internal ScriptScheduler Scheduler;

        internal ScriptSchedulerFactory(IWatchV1UptimeClock uptime) { _uptime = uptime; }

        public IWatchV1Scheduler Create(WatchV1SchedulerFire onFire)
        {
            Scheduler = new ScriptScheduler(_uptime);
            Scheduler.OnFire = onFire;
            return Scheduler;
        }
    }

    private sealed class RecordingLog : IWatchV1SupervisorLog
    {
        internal readonly List<string> Infos = new List<string>();
        internal readonly List<string> Alarms = new List<string>();

        public void Info(string message) { lock (Infos) { Infos.Add(message); } }
        public void Alarm(string message) { lock (Alarms) { Alarms.Add(message); } }
    }

    /// <summary>
    /// The transport the supervisor factory builds: records every Begin's attempt
    /// and call (index-aligned with the scripted wire requests) so the tests can
    /// build signed responses for CURRENT and for LATE superseded requests alike.
    /// </summary>
    private sealed class RecordingTransport : IWatchV1Transport
    {
        internal readonly IWatchV1Transport Inner;
        internal readonly List<WatchV1Attempt> Attempts = new List<WatchV1Attempt>();
        internal readonly List<WatchV1TransportCall> Calls = new List<WatchV1TransportCall>();

        internal RecordingTransport(IWatchV1Transport inner) { Inner = inner; }

        public WatchV1Correlation Correlation { get { return Inner.Correlation; } }
        public WatchV1TimeRecovery Time { get { return Inner.Time; } }

        public WatchV1Attempt Begin(WatchV1TransportCall call, WatchV1TransportCallback onCompleted)
        {
            WatchV1Attempt attempt = Inner.Begin(call, onCompleted);
            Attempts.Add(attempt);
            Calls.Add(call);
            return attempt;
        }

        public void AbortCurrent() { Inner.AbortCurrent(); }
    }

    private sealed class SupervisorTransportFactory : IWatchV1TransportFactory
    {
        private readonly RecordingWire _wire;
        private readonly ScriptWall _wall;
        private readonly WatchV1TimeRecovery _time;
        private readonly WatchV1ProcessIdentity _process;
        internal readonly List<RecordingTransport> Transports = new List<RecordingTransport>();

        internal SupervisorTransportFactory(RecordingWire wire, ScriptWall wall, WatchV1TimeRecovery time)
            : this(wire, wall, time, null)
        {
        }

        /// <summary>Fix round 1 (I2): every transport of the process shares ONE process identity.</summary>
        internal SupervisorTransportFactory(RecordingWire wire, ScriptWall wall, WatchV1TimeRecovery time,
            WatchV1ProcessIdentity process)
        {
            _wire = wire;
            _wall = wall;
            _time = time;
            _process = process;
        }

        internal RecordingTransport LastTransport { get { return Transports[Transports.Count - 1]; } }

        public IWatchV1Transport Create(WatchV1Credential credential)
        {
            RecordingTransport transport = new RecordingTransport(
                new WatchV1ApmTransport(_wire, credential.KeyId, credential.Secret, _wall, _time, _process));
            Transports.Add(transport);
            return transport;
        }
    }

    /// <summary>
    /// One supervisor over fully scripted clocks, a scripted wire, memory stores and
    /// a scriptable random source. Every scheduling decision is observed through the
    /// ScriptScheduler's recorded Arm delays; every cache write and wire request is
    /// observed in ORDER through the shared Events log.
    /// </summary>
    private sealed class SupervisorFixture
    {
        internal readonly List<string> Events = new List<string>();
        internal readonly ScriptWall Wall = new ScriptWall();
        internal readonly ScriptUptime Uptime = new ScriptUptime();
        internal readonly ScriptedWire Wire;
        internal readonly WatchV1TimeRecovery Time;
        /// <summary>Fix round 1 (I2): the ONE process identity every transport of this fixture shares.</summary>
        internal readonly WatchV1ProcessIdentity Process = new WatchV1ProcessIdentity();
        internal readonly SettableIdentitySource IdentitySource = new SettableIdentitySource();
        internal readonly MemoryIdentityStore IdentityStore = new MemoryIdentityStore();
        internal readonly MemoryPolicyCacheStore CacheStore = new MemoryPolicyCacheStore();
        internal readonly WatchV1CacheWriter CacheWriter;
        internal readonly WatchV1CacheReader CacheReader;
        internal readonly FixedCredentialProvider Credentials = new FixedCredentialProvider();
        internal readonly ScriptRandom Random = new ScriptRandom();
        internal readonly ScriptSchedulerFactory SchedulerFactory;
        internal readonly RecordingLog Log = new RecordingLog();
        internal readonly WatchV1Supervisor Supervisor;
        internal readonly SupervisorTransportFactory TransportFactory;

        internal ScriptScheduler Scheduler { get { return SchedulerFactory.Scheduler; } }
        internal RecordingTransport Transport { get { return TransportFactory.LastTransport; } }

        internal SupervisorFixture(bool allowLegacyInitial, bool explicitLegacy)
        {
            Wall.Ms = TransportWallBase;
            CacheStore.Events = Events;
            RecordingWire wire = new RecordingWire(Events);
            Wire = wire.Inner;
            Time = new WatchV1TimeRecovery(Uptime, new MemoryTimeStore());
            CacheWriter = new WatchV1CacheWriter(CacheStore, LocalPolicyKey(), null);
            CacheReader = new WatchV1CacheReader(CacheStore, LocalPolicyKey());
            WatchV1Credential credential = new WatchV1Credential();
            credential.DeviceId = "PC-001";
            credential.KeyId = "key-001";
            credential.Secret = Secret();
            Credentials.Current = credential;
            TransportFactory = new SupervisorTransportFactory(wire, Wall, Time, Process);
            SchedulerFactory = new ScriptSchedulerFactory(Uptime);
            WatchV1SupervisorConfig config = new WatchV1SupervisorConfig();
            config.UrlBase = "http://127.254.1.7:8788";
            config.WatchTimeoutMs = 28000;
            config.AllowLegacyInitial = allowLegacyInitial;
            config.ExplicitLegacy = explicitLegacy;
            Supervisor = new WatchV1Supervisor(config, IdentitySource, IdentityStore, Credentials,
                TransportFactory, CacheWriter, CacheReader, Uptime, Random, SchedulerFactory, Log);
        }
    }

    private static SupervisorFixture NewSupervisorFixture()
    {
        return new SupervisorFixture(false, false);
    }

    private static WatchV1Identity SupIdentity(string username, long sessionId, long logonId, long generation)
    {
        WatchV1Identity identity = Id(username, sessionId, logonId);
        identity.IdentityGeneration = generation;
        identity.Provisioned = true;
        return identity;
    }

    private static void SeedIdentity(SupervisorFixture fx, WatchV1Identity identity)
    {
        fx.IdentitySource.Current = identity.Clone();
        fx.IdentityStore.Record = identity.Clone();
    }

    private static WatchV1Attempt AttemptOf(SupervisorFixture fx, int index)
    {
        return fx.Transport.Attempts[index];
    }

    private static WatchV1TransportCall CallOf(SupervisorFixture fx, int index)
    {
        return fx.Transport.Calls[index];
    }

    /// <summary>Advances the scripted clock to the armed due time and fires the scheduler.</summary>
    private static void FireScheduler(SupervisorFixture fx)
    {
        if (!fx.Scheduler.Armed) return;
        if (fx.Uptime.Ms < fx.Scheduler.DueAtMs) fx.Uptime.Ms = fx.Scheduler.DueAtMs;
        fx.Scheduler.Fire();
    }

    private static WatchV1CacheSnapshot VerifiedCache(SupervisorFixture fx)
    {
        return fx.CacheReader.ReadVerified();
    }

    private static bool IsWatchRequest(ScriptedRequest request)
    {
        return request.Url.IndexOf("/api/policy/watch?", StringComparison.Ordinal) >= 0;
    }

    private static bool IsVersionRequest(ScriptedRequest request)
    {
        return request.Url.IndexOf("/api/policy/version?", StringComparison.Ordinal) >= 0;
    }

    private static void Supervisor_SinglePolicyOperationInFlight()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        // a fresh device with no trusted cache: identity-pending baseline first, then the empty-tuple watch
        Expect(fx.Wire.Requests.Count == 1, "Start did not begin exactly one policy request");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "a fresh unprovisioned-cache device did not start identity-pending");
        WatchV1CacheSnapshot pending = VerifiedCache(fx);
        Expect(pending != null && pending.State == WatchV1CacheState.IdentityPending,
            "Start did not write the identity-pending baseline before the request");
        Expect(string.Equals(pending.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "Start did not write the exact fixed SafeBaseline");

        // scheduled actions firing while one request is in flight must never start a
        // SECOND policy operation (spec 8.1: at most one policy network operation)
        fx.Uptime.Ms += 60000;
        FireScheduler(fx);
        FireScheduler(fx);
        FireScheduler(fx);
        Expect(fx.Wire.Requests.Count == 1,
            "a scheduled action started a second policy operation while one was in flight");

        // a session change to a NEW identity: abort the old request, write the new
        // baseline, begin the new-identity request - still exactly one ACTIVE operation
        fx.IdentitySource.Current = SupIdentity("user-b", 1, 200, 5);
        fx.Uptime.Ms += 1000;
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Wire.Requests.Count == 2, "the identity change did not begin the new-identity request");
        Expect(fx.Wire.Requests[0].Aborts == 1, "the pending flow did not abort the old-identity request");
        Expect(fx.Wire.Requests[1].Aborts == 0, "the new-identity request was aborted at birth");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "the identity change did not enter identity-pending");
        WatchV1CacheSnapshot newPending = VerifiedCache(fx);
        Expect(newPending.IdentityGeneration == 6, "the pending baseline did not carry the advanced generation");
        Expect(string.Equals(newPending.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "the new pending baseline was not the exact fixed SafeBaseline");

        // the OLD request's late signed 200 arrives: a stale drop, never a state change
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase + 60000, "pol-stale-01", 41));
        Expect(fx.Wire.Requests.Count == 2, "a stale old-identity completion built a new request");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "a stale old-identity completion changed the supervisor state");
        Expect(fx.Supervisor.StaleDropCount == 1,
            "the stale old-identity completion was not counted as a stale drop: " + fx.Supervisor.StaleDropCount);
        WatchV1CacheSnapshot afterStale = VerifiedCache(fx);
        Expect(afterStale.State == WatchV1CacheState.IdentityPending && afterStale.IdentityGeneration == 6,
            "a stale old-identity completion changed the cache");

        // the pending request completes ready: a valid 200 immediately begins the next watch
        fx.Wire.Requests[1].Complete(Signed200(AttemptOf(fx, 1), CallOf(fx, 1), TransportWallBase + 90000, "pol-fresh-02", 42));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching,
            "a signed new-identity 200 did not clear identity-pending");
        Expect(fx.Wire.Requests.Count == 3, "a valid 200 did not immediately begin the next watch");
        Expect(fx.Wire.Requests[2].Url.IndexOf("identityGeneration=6", StringComparison.Ordinal) >= 0,
            "the next watch did not carry the new identity generation");
        Expect(fx.Wire.Requests[2].Url.IndexOf("effectiveRev=42&", StringComparison.Ordinal) >= 0,
            "the next watch did not carry the newly applied tuple");
        WatchV1CacheSnapshot ready = VerifiedCache(fx);
        Expect(ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 42,
            "the new-identity ready cache was not written");

        // stopping aborts the in-flight watch; its Aborted completion is shutdown
        // bookkeeping and nothing reconnects
        fx.Supervisor.Stop();
        Expect(fx.Wire.Requests[2].Aborts == 1, "Stop did not abort the in-flight policy request");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Stopped, "Stop did not enter Stopped");
        fx.Wire.Requests[2].Fail(new WebException("stopped", null, WebExceptionStatus.RequestCanceled, null));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Stopped,
            "the stop-time completion reconnected the supervisor");
        fx.Uptime.Ms += 120000;
        FireScheduler(fx);
        Expect(fx.Wire.Requests.Count == 3, "the stopped supervisor built a new policy request");
        Console.WriteLine("PASS Supervisor_SinglePolicyOperationInFlight");
    }

    private static void Supervisor_IdentityPendingWritesBaselineBeforeRequest()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        // converge to ready first so a REAL previous-user KV exists to be replaced
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the first 200 did not reach Watching");
        WatchV1CacheSnapshot ready = VerifiedCache(fx);
        Expect(ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 41, "the ready cache was not written");
        Expect(fx.Wire.Requests.Count == 2, "the 200 did not immediately begin the next watch");
        int eventsBefore = fx.Events.Count;

        // the session change to a NEW user: generation+1 persisted, SafeBaseline written,
        // THEN the first new-identity request - in exactly that order (spec 8.4)
        fx.IdentitySource.Current = SupIdentity("user-b", 1, 200, 5);
        fx.Uptime.Ms += 2000;
        fx.Supervisor.OnIdentityChanged();

        Expect(fx.Events.Count == eventsBefore + 2,
            "the identity change produced " + (fx.Events.Count - eventsBefore) + " events instead of baseline+request");
        string baselineEvent = fx.Events[eventsBefore];
        string requestEvent = fx.Events[eventsBefore + 1];
        Expect(baselineEvent.StartsWith("cache-save:", StringComparison.Ordinal),
            "the first identity-change event was not the SafeBaseline write: " + baselineEvent);
        Expect(requestEvent.StartsWith("request:", StringComparison.Ordinal),
            "the second identity-change event was not the new-identity request: " + requestEvent);
        Expect(requestEvent.IndexOf("identityGeneration=6", StringComparison.Ordinal) >= 0,
            "the new request did not carry the advanced identity generation");
        Expect(requestEvent.IndexOf("&effectiveRev=0&", StringComparison.Ordinal) >= 0,
            "the new request did not carry the EMPTY applied tuple");

        WatchV1CacheSnapshot pending = VerifiedCache(fx);
        Expect(pending.State == WatchV1CacheState.IdentityPending, "the cache was not identity-pending");
        Expect(pending.IdentityGeneration == 6, "the pending wire did not carry generation 6");
        Expect(pending.HighWaterRev == 41, "identity-pending did not preserve the watch high-water");
        Expect(string.Equals(pending.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "identity-pending did not write the exact fixed SafeBaseline (previous user KV survived)");
        Expect(pending.Kv.IndexOf("pol-ready-01", StringComparison.Ordinal) < 0,
            "the previous user's policy id leaked into the pending SafeBaseline");

        // the new identity converges: only a signed 200 for the new generation clears pending
        fx.Wire.Requests[2].Complete(Signed200(AttemptOf(fx, 2), CallOf(fx, 2), TransportWallBase + 30000, "pol-user-b", 42));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the new-identity 200 did not clear pending");
        WatchV1CacheSnapshot newReady = VerifiedCache(fx);
        Expect(newReady.State == WatchV1CacheState.Ready && newReady.EffectiveRev == 42
            && newReady.IdentityGeneration == 6,
            "the new identity's ready cache was not written");
        fx.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_IdentityPendingWritesBaselineBeforeRequest");
    }

    private static void Supervisor_204ReconnectJitterIs200To1000Ms()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        int armsBefore = fx.Scheduler.ArmedDelays.Count;

        // three healthy 204 cycles: the reconnect stagger must be uniform 200..1000 ms
        fx.Random.Script.Enqueue(0.0);
        fx.Random.Script.Enqueue(0.5);
        fx.Random.Script.Enqueue(1.0);
        for (int i = 0; i < 3; i++)
        {
            int index = fx.Wire.Requests.Count - 1;
            fx.Uptime.Ms += 28000;
            fx.Wire.Requests[index].Complete(Signed204(AttemptOf(fx, index), CallOf(fx, index), TransportWallBase + 28000 + i));
            FireScheduler(fx);   // the armed stagger fires the next watch
        }
        Expect(fx.Scheduler.ArmedDelays.Count == armsBefore + 3,
            "the 204 cycles armed " + (fx.Scheduler.ArmedDelays.Count - armsBefore) + " staggers instead of 3");
        long d0 = fx.Scheduler.ArmedDelays[armsBefore];
        long d1 = fx.Scheduler.ArmedDelays[armsBefore + 1];
        long d2 = fx.Scheduler.ArmedDelays[armsBefore + 2];
        Expect(d0 == 200, "the 204 stagger at unit 0.0 was " + d0 + " instead of 200 ms");
        Expect(d1 == 600, "the 204 stagger at unit 0.5 was " + d1 + " instead of 600 ms");
        Expect(d2 == 1000, "the 204 stagger at unit 1.0 was " + d2 + " instead of 1000 ms");
        Expect(fx.Wire.Requests.Count == 5, "the staggered reconnects did not rebuild the watch");
        fx.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_204ReconnectJitterIs200To1000Ms");
    }

    /// <summary>Enters version fallback through three consecutive network failures on the watch.</summary>
    private static void EnterFallbackThroughFailures(SupervisorFixture fx)
    {
        for (int i = 0; i < 3; i++)
        {
            FireScheduler(fx);   // the armed backoff starts the next attempt (a no-op on the first pass)
            int index = fx.Wire.Requests.Count - 1;
            fx.Wire.Requests[index].Fail(
                new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
        }
    }

    private static void Supervisor_HealthyVersionPollsWithin2To5Seconds()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the seed 200 did not reach Watching");
        int armsBefore = fx.Scheduler.ArmedDelays.Count;

        // three network failures enter the bounded version fallback (u=0.5: exact 1000/2000/4000)
        EnterFallbackThroughFailures(fx);
        Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "three consecutive network failures did not enter VersionFallback");
        long b0 = fx.Scheduler.ArmedDelays[armsBefore];
        long b1 = fx.Scheduler.ArmedDelays[armsBefore + 1];
        long b2 = fx.Scheduler.ArmedDelays[armsBefore + 2];
        Expect(b0 == 1000 && b1 == 2000 && b2 == 4000,
            "the failure backoff was not the shared 1/2/4 s sequence: " + b0 + "/" + b1 + "/" + b2);

        // the armed backoff fires the first VERSION poll (not a watch probe before 60 s)
        fx.Uptime.Ms += b2;
        FireScheduler(fx);
        Expect(fx.Wire.Requests.Count == 5, "the backoff did not start the next policy operation");
        Expect(IsVersionRequest(fx.Wire.Requests[4]),
            "the degraded poll was not a /api/policy/version request: " + fx.Wire.Requests[4].Url);

        // a healthy version 200 with the SAME tuple: wait uniform 2000..5000 ms before the next poll
        fx.Random.Script.Enqueue(0.0);
        fx.Uptime.Ms += 700;
        fx.Wire.Requests[4].Complete(Version200(AttemptOf(fx, 4), CallOf(fx, 4), TransportWallBase + 50000));
        long h0 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(h0 == 2000, "the healthy version wait at unit 0.0 was " + h0 + " instead of 2000 ms");

        fx.Random.Script.Enqueue(0.5);
        fx.Uptime.Ms += h0;
        FireScheduler(fx);
        Expect(IsVersionRequest(fx.Wire.Requests[5]), "the healthy poll did not rebuild the version request");
        fx.Wire.Requests[5].Complete(Version200(AttemptOf(fx, 5), CallOf(fx, 5), TransportWallBase + 60000));
        long h1 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(h1 == 3500, "the healthy version wait at unit 0.5 was " + h1 + " instead of 3500 ms");

        fx.Random.Script.Enqueue(1.0);
        fx.Uptime.Ms += h1;
        FireScheduler(fx);
        fx.Wire.Requests[6].Complete(Version200(AttemptOf(fx, 6), CallOf(fx, 6), TransportWallBase + 70000));
        long h2 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(h2 == 5000, "the healthy version wait at unit 1.0 was " + h2 + " instead of 5000 ms");

        // no WATCH PROBE may be issued before the 60..90 s probe due
        for (int i = 4; i < fx.Wire.Requests.Count; i++)
            Expect(IsVersionRequest(fx.Wire.Requests[i]),
                "a watch probe was issued before the 60..90 s probe due: request " + i);
        fx.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_HealthyVersionPollsWithin2To5Seconds");
    }

    private static void Supervisor_FailuresShareBoundedBackoff()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        int armsBefore = fx.Scheduler.ArmedDelays.Count;
        // the PROBE draw at fallback entry comes BEFORE the third backoff draw
        // (EnterFallback runs inside RecordFailure before the delay): scripted to
        // 1.0 (90 s) so the first six backoff arms stay the pure shared sequence
        fx.Random.Script.Enqueue(0.5);
        fx.Random.Script.Enqueue(0.5);
        fx.Random.Script.Enqueue(1.0);

        // failures 1..3 on the watch: shared 1, 2, 4 s backoff + fallback entry
        EnterFallbackThroughFailures(fx);
        Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "three consecutive network failures did not enter VersionFallback");

        // the backoff fires the first version poll; its REAL 7 s total-timeout timer
        // fires and the wire raises RequestCanceled: a TIMEOUT terminal the
        // supervisor MUST handle with the shared backoff (IsCurrent is false)
        fx.Uptime.Ms += fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        FireScheduler(fx);
        Expect(IsVersionRequest(fx.Wire.Requests[4]), "the degraded poll was not a version request");
        Thread.Sleep(7600);
        Expect(fx.Wire.Requests[4].Aborts == 1,
            "the real total-timeout timer did not abort the version request");
        fx.Wire.Requests[4].Fail(new WebException("timeout", null, WebExceptionStatus.RequestCanceled, null));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "the timeout terminal did not keep the version fallback state");

        // failures 5..7 keep advancing the SAME shared sequence: 16, 30, 30 s (clamped)
        for (int i = 0; i < 3; i++)
        {
            long arm = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
            fx.Uptime.Ms += arm;
            FireScheduler(fx);
            int index = fx.Wire.Requests.Count - 1;
            fx.Wire.Requests[index].Fail(
                new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
        }

        long[] delays = new long[7];
        for (int i = 0; i < 7; i++) delays[i] = fx.Scheduler.ArmedDelays[armsBefore + i];
        Expect(delays[0] == 1000 && delays[1] == 2000 && delays[2] == 4000,
            "the first three backoff arms were not 1/2/4 s: " + delays[0] + "/" + delays[1] + "/" + delays[2]);
        Expect(delays[3] == 8000, "the TIMEOUT terminal did not share the 8 s backoff: " + delays[3]);
        Expect(delays[4] == 16000, "the fifth failure did not share the 16 s backoff: " + delays[4]);
        Expect(delays[5] == 30000, "the sixth failure did not reach the 30 s backoff: " + delays[5]);
        Expect(delays[6] == 30000, "the seventh failure did not clamp at 30 s: " + delays[6]);

        // a valid response resets the shared sequence: the next failure starts at 1 s again
        long arm7 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        fx.Uptime.Ms += arm7;
        FireScheduler(fx);
        int lastIndex = fx.Wire.Requests.Count - 1;
        fx.Wire.Requests[lastIndex].Complete(Version200(AttemptOf(fx, lastIndex), CallOf(fx, lastIndex), TransportWallBase + 300000));
        long healthy = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(healthy >= 2000 && healthy <= 5000,
            "the valid version 200 did not reset the failure sequence to the healthy wait: " + healthy);
        fx.Uptime.Ms += healthy;
        FireScheduler(fx);
        int failIndex = fx.Wire.Requests.Count - 1;
        fx.Wire.Requests[failIndex].Fail(
            new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
        long afterReset = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(afterReset == 1000, "the shared backoff did not restart at 1 s after a valid response: " + afterReset);
        fx.Supervisor.Stop();

        // the jitter bounds at unit 1.0: 20% up, clamped at 30 s from step 6
        SupervisorFixture fx2 = NewSupervisorFixture();
        SeedIdentity(fx2, SupIdentity("user-a", 1, 100, 5));
        fx2.Supervisor.Start();
        fx2.Wire.Requests[0].Complete(Signed200(AttemptOf(fx2, 0), CallOf(fx2, 0), TransportWallBase, "pol-ready-01", 41));
        for (int i = 0; i < 8; i++) fx2.Random.Script.Enqueue(1.0);
        for (int i = 0; i < 6; i++)
        {
            FireScheduler(fx2);
            int index = fx2.Wire.Requests.Count - 1;
            fx2.Wire.Requests[index].Fail(
                new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
        }
        long[] jittered = new long[6];
        for (int i = 0; i < 6; i++) jittered[i] = fx2.Scheduler.ArmedDelays[fx2.Scheduler.ArmedDelays.Count - 6 + i];
        Expect(jittered[0] == 1200, "the +20% jitter at unit 1.0 was " + jittered[0] + " instead of 1200 ms");
        Expect(jittered[1] == 2400 && jittered[2] == 4800 && jittered[3] == 9600 && jittered[4] == 19200,
            "the +20% jitter sequence was not 1200/2400/4800/9600/19200");
        Expect(jittered[5] == 30000,
            "the +20% jitter at step 6 (" + (30000L * 6 / 5) + ") was not clamped to 30 s: " + jittered[5]);
        fx2.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_FailuresShareBoundedBackoff");
    }

    private static void Supervisor_429HonorsSignedRetryAfter()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        int armsBefore = fx.Scheduler.ArmedDelays.Count;
        // fallback entry draws the probe due (unit 0.5 -> 75 s), then the Retry-After jitter
        fx.Random.Script.Enqueue(0.5);
        fx.Random.Script.Enqueue(0.1);
        fx.Wire.Requests[1].Complete(SignedError(AttemptOf(fx, 1), CallOf(fx, 1), 429, "overloaded", TransportWallBase, 10000));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "one 429 did not immediately enter VersionFallback");
        long d = fx.Scheduler.ArmedDelays[armsBefore];
        Expect(d == 10200, "the 429 retry did not honor signed Retry-After 10000 ms + 20%*0.1 jitter: " + d);

        // a Retry-After of 60 s with +20% jitter must clamp back to 60 s
        SupervisorFixture fx2 = NewSupervisorFixture();
        SeedIdentity(fx2, SupIdentity("user-a", 1, 100, 5));
        fx2.Supervisor.Start();
        fx2.Wire.Requests[0].Complete(Signed200(AttemptOf(fx2, 0), CallOf(fx2, 0), TransportWallBase, "pol-ready-01", 41));
        int armsBefore2 = fx2.Scheduler.ArmedDelays.Count;
        fx2.Random.Script.Enqueue(0.5);
        fx2.Random.Script.Enqueue(0.5);
        fx2.Wire.Requests[1].Complete(SignedError(AttemptOf(fx2, 1), CallOf(fx2, 1), 429, "overloaded", TransportWallBase, 60000));
        long d2 = fx2.Scheduler.ArmedDelays[armsBefore2];
        Expect(d2 == 60000, "the 429 retry was not clamped to 60 s: " + d2);

        // a signed Retry-After below 1 s falls back to the shared backoff
        SupervisorFixture fx3 = NewSupervisorFixture();
        SeedIdentity(fx3, SupIdentity("user-a", 1, 100, 5));
        fx3.Supervisor.Start();
        fx3.Wire.Requests[0].Complete(Signed200(AttemptOf(fx3, 0), CallOf(fx3, 0), TransportWallBase, "pol-ready-01", 41));
        int armsBefore3 = fx3.Scheduler.ArmedDelays.Count;
        fx3.Random.Script.Enqueue(0.5);
        fx3.Random.Script.Enqueue(0.5);
        fx3.Wire.Requests[1].Complete(SignedError(AttemptOf(fx3, 1), CallOf(fx3, 1), 429, "overloaded", TransportWallBase, 0));
        long d3 = fx3.Scheduler.ArmedDelays[armsBefore3];
        Expect(d3 == 1000, "a malformed Retry-After did not fall back to the shared 1 s backoff: " + d3);
        fx.Supervisor.Stop();
        fx2.Supervisor.Stop();
        fx3.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_429HonorsSignedRetryAfter");
    }

    private static void Supervisor_TenthCredentialFailureMarksNeedsProvisioning()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the seed 200 did not reach Watching");
        int savesBefore = fx.CacheStore.Saves;

        // ten consecutive signed unknown_key 401s: credential failures
        for (int i = 0; i < 10; i++)
        {
            FireScheduler(fx);   // the armed backoff/poll starts the next attempt (a no-op on the first pass)
            int index = fx.Wire.Requests.Count - 1;
            fx.Wire.Requests[index].Complete(
                SignedError(AttemptOf(fx, index), CallOf(fx, index), 401, "unknown_key", TransportWallBase + i * 40000, 0));
            if (i < 9)
            {
                Expect(!fx.Supervisor.NeedsProvisioning,
                    "NeedsProvisioning was marked before the tenth credential failure (at " + (i + 1) + ")");
                Expect(fx.Log.Alarms.Count == 0, "a credential-failure alarm fired before the tenth failure");
            }
        }
        Expect(fx.Supervisor.NeedsProvisioning,
            "the tenth consecutive credential failure did not mark NeedsProvisioning");
        Expect(fx.Log.Alarms.Count == 1,
            "the tenth credential failure did not raise exactly one alarm: " + fx.Log.Alarms.Count);
        Expect(fx.Supervisor.ConsecutiveCredentialFailures == 10,
            "the credential failure counter did not reach 10: " + fx.Supervisor.ConsecutiveCredentialFailures);
        long arm10 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(arm10 >= 30000, "the NeedsProvisioning auto-request was not floored to 30 s: " + arm10);

        // the READY cache keeps the last trusted same-identity policy (no SafeBaseline churn)
        WatchV1CacheSnapshot ready = VerifiedCache(fx);
        Expect(ready != null && ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 41,
            "the credential failures overwrote the ready cache");
        Expect(fx.CacheStore.Saves == savesBefore, "the credential failures wrote the policy cache");

        // further failures keep the mark but never re-alarm
        FireScheduler(fx);
        int index11 = fx.Wire.Requests.Count - 1;
        fx.Wire.Requests[index11].Complete(
            SignedError(AttemptOf(fx, index11), CallOf(fx, index11), 401, "unknown_key", TransportWallBase + 500000, 0));
        Expect(fx.Supervisor.NeedsProvisioning, "the eleventh credential failure cleared NeedsProvisioning");
        Expect(fx.Log.Alarms.Count == 1, "the eleventh credential failure re-alarmed");

        // a valid response recovers: the mark clears and the failure sequence resets
        FireScheduler(fx);
        int index12 = fx.Wire.Requests.Count - 1;
        if (IsVersionRequest(fx.Wire.Requests[index12]))
            fx.Wire.Requests[index12].Complete(Version200(AttemptOf(fx, index12), CallOf(fx, index12), TransportWallBase + 600000));
        else
            fx.Wire.Requests[index12].Complete(Signed204(AttemptOf(fx, index12), CallOf(fx, index12), TransportWallBase + 600000));
        Expect(!fx.Supervisor.NeedsProvisioning, "a valid response did not clear NeedsProvisioning");
        Expect(fx.Supervisor.ConsecutiveCredentialFailures == 0,
            "a valid response did not reset the credential failure counter");
        fx.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_TenthCredentialFailureMarksNeedsProvisioning");
    }

    private static void Supervisor_WatchRecoveryRequiresThreeValidResponses()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        EnterFallbackThroughFailures(fx);
        Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "three network failures did not enter VersionFallback");
        long fallbackEntryClock = fx.Uptime.Ms;

        // advance past the 60..90 s probe due (unit 0.5 -> 75 s) and fire the next poll:
        // the chooser must send the WATCH PROBE
        fx.Uptime.Ms = fallbackEntryClock + 75000;
        FireScheduler(fx);
        int probeIndex = fx.Wire.Requests.Count - 1;
        Expect(IsWatchRequest(fx.Wire.Requests[probeIndex]),
            "the due probe was not a watch request: " + fx.Wire.Requests[probeIndex].Url);

        // three consecutive VALID 200/204 watch responses exit the degradation
        for (int i = 0; i < 3; i++)
        {
            fx.Wire.Requests[probeIndex + i].Complete(
                Signed204(AttemptOf(fx, probeIndex + i), CallOf(fx, probeIndex + i), TransportWallBase + 100000 + i));
            if (i < 2)
            {
                Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
                    "the " + (i + 1) + "th valid probe response left the fallback early");
                Expect(fx.Supervisor.ProbeValidCount == i + 1,
                    "the probe valid counter did not advance: " + fx.Supervisor.ProbeValidCount);
                long stagger = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
                fx.Uptime.Ms += stagger;
                FireScheduler(fx);
                Expect(IsWatchRequest(fx.Wire.Requests[fx.Wire.Requests.Count - 1]),
                    "the recovery hold did not keep probing the watch");
            }
        }
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching,
            "three consecutive valid watch responses did not exit VersionFallback");
        Expect(!fx.Supervisor.Degraded, "the supervisor still reported degraded after recovery");
        long lastStagger = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        fx.Uptime.Ms += lastStagger;
        FireScheduler(fx);
        Expect(IsWatchRequest(fx.Wire.Requests[fx.Wire.Requests.Count - 1]),
            "the recovered supervisor did not return to the normal watch cycle");

        // a probe FAILURE mid-recovery: back to shared backoff AND the version state
        SupervisorFixture fx2 = NewSupervisorFixture();
        SeedIdentity(fx2, SupIdentity("user-a", 1, 100, 5));
        fx2.Supervisor.Start();
        fx2.Wire.Requests[0].Complete(Signed200(AttemptOf(fx2, 0), CallOf(fx2, 0), TransportWallBase, "pol-ready-01", 41));
        EnterFallbackThroughFailures(fx2);
        long entry2 = fx2.Uptime.Ms;
        fx2.Uptime.Ms = entry2 + 90000;
        FireScheduler(fx2);
        int probe1 = fx2.Wire.Requests.Count - 1;
        Expect(IsWatchRequest(fx2.Wire.Requests[probe1]), "the due probe was not a watch request");
        fx2.Wire.Requests[probe1].Complete(Signed204(AttemptOf(fx2, probe1), CallOf(fx2, probe1), TransportWallBase + 200000));
        Expect(fx2.Supervisor.ProbeValidCount == 1, "the valid probe did not enter the recovery hold");
        long stagger1 = fx2.Scheduler.ArmedDelays[fx2.Scheduler.ArmedDelays.Count - 1];
        fx2.Uptime.Ms += stagger1;
        FireScheduler(fx2);
        int probe2 = fx2.Wire.Requests.Count - 1;
        fx2.Wire.Requests[probe2].Fail(
            new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
        Expect(fx2.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "the failed probe did not return to the version state");
        Expect(fx2.Supervisor.ProbeValidCount == 0, "the failed probe did not reset the recovery counter");
        long backoff = fx2.Scheduler.ArmedDelays[fx2.Scheduler.ArmedDelays.Count - 1];
        fx2.Uptime.Ms += backoff;
        FireScheduler(fx2);
        Expect(IsVersionRequest(fx2.Wire.Requests[fx2.Wire.Requests.Count - 1]),
            "the failed probe did not return to shared backoff and version polling");
        fx.Supervisor.Stop();
        fx2.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_WatchRecoveryRequiresThreeValidResponses");
    }

    private static void Supervisor_Unsigned404CannotDowngradeEstablishedV1()
    {
        // ESTABLISHED v1 trust: unsigned 404/401 are bounded network failures,
        // never a Legacy downgrade
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        for (int i = 0; i < 3; i++)
        {
            FireScheduler(fx);
            int index = fx.Wire.Requests.Count - 1;
            fx.Wire.Requests[index].Complete(UnsignedError(AttemptOf(fx, index), 404, "route_unavailable"));
            Expect(fx.Supervisor.State != WatchV1SupervisorState.Legacy,
                "an unsigned 404 downgraded ESTABLISHED v1 to Legacy");
        }
        Expect(fx.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "three unsigned 404s did not enter the bounded version fallback");
        fx.Supervisor.Stop();

        // FRESH device with allowLegacyInitial: the first unsigned 404 may enter Legacy
        SupervisorFixture fx2 = new SupervisorFixture(true, false);
        SeedIdentity(fx2, SupIdentity("user-a", 1, 100, 5));
        fx2.Supervisor.Start();
        Expect(fx2.Wire.Requests.Count == 1, "the fresh device did not begin its first v1 watch");
        fx2.Wire.Requests[0].Complete(UnsignedError(AttemptOf(fx2, 0), 404, "route_unavailable"));
        Expect(fx2.Supervisor.State == WatchV1SupervisorState.Legacy,
            "the first unsigned 404 with allowLegacyInitial did not enter Legacy");
        fx2.Uptime.Ms += 120000;
        FireScheduler(fx2);
        fx2.Supervisor.OnIdentityChanged();
        Expect(fx2.Wire.Requests.Count == 1, "the Legacy supervisor kept issuing v1 policy requests");

        // EXPLICIT legacy mode: no v1 request at all
        SupervisorFixture fx3 = new SupervisorFixture(false, true);
        SeedIdentity(fx3, SupIdentity("user-a", 1, 100, 5));
        fx3.Supervisor.Start();
        Expect(fx3.Supervisor.State == WatchV1SupervisorState.Legacy,
            "explicit legacy mode did not start in Legacy");
        Expect(fx3.Wire.Requests.Count == 0, "explicit legacy mode issued a v1 policy request");
        fx3.Uptime.Ms += 120000;
        FireScheduler(fx3);
        fx3.Supervisor.OnIdentityChanged();
        Expect(fx3.Wire.Requests.Count == 0, "explicit legacy mode issued a v1 policy request after a session change");
        Console.WriteLine("PASS Supervisor_Unsigned404CannotDowngradeEstablishedV1");
    }

    /// <summary>
    /// Fix round 1: protocol trust is DEVICE-level. A VERIFIED identity-pending (or
    /// revoked) SafeBaseline cache that preserved a positive watch high-water proves v1
    /// was already established (only a converged v1 200 ever raises the high-water),
    /// so a restart out of a legal pending state must NOT treat an unsigned 404 as an
    /// old server and enter Legacy (spec 10.2). The FIRST migration without any v1
    /// evidence (no cache, or a pending/legacy wire with high-water 0) keeps the
    /// allowLegacyInitial old-server exit, and the revoked terminal semantics are
    /// unchanged.
    /// </summary>
    private static void Supervisor_PendingRestartRetainsV1TrustAndRejectsUnsignedLegacy()
    {
        // Phase 1: establish v1 trust the normal way, then enter a LEGAL identity-pending
        // state whose signed wire is source=safe-baseline with the high-water PRESERVED -
        // exactly what a restart sees after a crash or a service stop mid-pending.
        SupervisorFixture fx = new SupervisorFixture(true, false);
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the seed 200 did not reach Watching");
        WatchV1CacheSnapshot ready = VerifiedCache(fx);
        Expect(ready.State == WatchV1CacheState.Ready && ready.HighWaterRev == 41,
            "the ready cache did not establish the watch high-water");
        fx.IdentitySource.Current = SupIdentity("user-b", 1, 200, 5);
        fx.Uptime.Ms += 2000;
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "the identity change did not enter identity-pending");
        WatchV1CacheSnapshot pending = VerifiedCache(fx);
        Expect(pending.Source == "safe-baseline" && pending.HighWaterRev == 41,
            "the pending SafeBaseline wire did not preserve the watch high-water");
        fx.Supervisor.Stop();

        // Phase 2: RESTART over the same stores with AllowLegacyInitial=true. The signed
        // pending cache (watch_version=1, high-water 41 > 0) proves v1 was established,
        // so an unsigned 404 must stay a bounded v1 network failure - never Legacy.
        WatchV1SupervisorConfig config = new WatchV1SupervisorConfig();
        config.UrlBase = "http://127.254.1.7:8788";
        config.WatchTimeoutMs = 28000;
        config.AllowLegacyInitial = true;
        config.ExplicitLegacy = false;
        WatchV1Supervisor restarted = new WatchV1Supervisor(config, fx.IdentitySource, fx.IdentityStore,
            fx.Credentials, fx.TransportFactory, fx.CacheWriter, fx.CacheReader, fx.Uptime, fx.Random,
            fx.SchedulerFactory, fx.Log);
        restarted.Start();
        Expect(restarted.State == WatchV1SupervisorState.IdentityPending,
            "the restart did not resume the identity-pending flow");
        Expect(fx.Wire.Requests.Count == 4, "the restart did not begin the empty-tuple pending watch");
        Expect(fx.Transport.Attempts.Count == 1, "the restart did not build its own transport");

        int armsBefore = fx.Scheduler.ArmedDelays.Count;
        int savesBefore = fx.CacheStore.Saves;
        fx.Wire.Requests[3].Complete(UnsignedError(fx.Transport.Attempts[0], 404, "route_unavailable"));
        Expect(restarted.State != WatchV1SupervisorState.Legacy,
            "an unsigned 404 downgraded a device whose signed cache proves v1 (pending high-water restart)");
        Expect(restarted.State == WatchV1SupervisorState.IdentityPending,
            "the unsigned 404 changed the pending state");
        Expect(fx.Scheduler.ArmedDelays.Count == armsBefore + 1,
            "the unsigned 404 did not take the bounded v1 shared backoff");
        Expect(fx.CacheStore.Saves == savesBefore,
            "the unsigned 404 rewrote the signed cache state");
        WatchV1CacheSnapshot after = VerifiedCache(fx);
        Expect(after.State == WatchV1CacheState.IdentityPending && after.HighWaterRev == 41
            && string.Equals(after.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "identity-pending did not keep the exact SafeBaseline and high-water after the unsigned 404");

        // the bounded v1 flow recovers: the backoff fires, the empty-tuple pending watch
        // gets a signed 200 for the new identity and converges ready
        FireScheduler(fx);
        Expect(fx.Transport.Attempts.Count == 2, "the backoff did not rebuild the pending watch");
        fx.Wire.Requests[4].Complete(Signed200(fx.Transport.Attempts[1], fx.Transport.Calls[1],
            TransportWallBase + 300000, "pol-restart-02", 42));
        Expect(restarted.State == WatchV1SupervisorState.Watching,
            "the pending restart did not converge ready on the signed 200");
        WatchV1CacheSnapshot recovered = VerifiedCache(fx);
        Expect(recovered.State == WatchV1CacheState.Ready && recovered.EffectiveRev == 42
            && recovered.HighWaterRev == 42,
            "the recovered ready cache did not raise the preserved high-water");
        restarted.Stop();

        // Contrast (unchanged first migration): NO v1 evidence at all - a fresh device
        // with allowLegacyInitial may still treat the first unsigned 404 as an old server.
        SupervisorFixture fresh = new SupervisorFixture(true, false);
        SeedIdentity(fresh, SupIdentity("user-a", 1, 100, 5));
        fresh.Supervisor.Start();
        fresh.Wire.Requests[0].Complete(UnsignedError(AttemptOf(fresh, 0), 404, "route_unavailable"));
        Expect(fresh.Supervisor.State == WatchV1SupervisorState.Legacy,
            "the first migration without any v1 evidence lost its allowLegacyInitial old-server exit");
    }

    private static void Supervisor_ValidDeviceRevokedEntersRevokedAndStopsRequests()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the seed 200 did not reach Watching");
        int savesBefore = fx.CacheStore.Saves;
        int requestsBefore = fx.Wire.Requests.Count;

        // a VALID signed device_revoked writes the revoked SafeBaseline and stops all requests
        fx.Wire.Requests[1].Complete(
            SignedError(AttemptOf(fx, 1), CallOf(fx, 1), 403, "device_revoked", TransportWallBase, 0));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Revoked,
            "a valid device_revoked did not enter Revoked");
        WatchV1CacheSnapshot revoked = VerifiedCache(fx);
        Expect(revoked != null && revoked.State == WatchV1CacheState.Revoked,
            "device_revoked did not write the revoked cache state");
        Expect(string.Equals(revoked.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "the revoked cache was not the exact fixed SafeBaseline");
        Expect(revoked.HighWaterRev == 41, "revocation did not preserve the watch high-water");
        Expect(fx.CacheStore.Saves == savesBefore + 1, "revocation did not bump the cache write count");

        fx.Uptime.Ms += 300000;
        FireScheduler(fx);
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Wire.Requests.Count == requestsBefore,
            "the revoked supervisor issued another policy request");
        fx.Supervisor.Stop();
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Stopped, "Stop after revoke did not enter Stopped");

        // an UNSIGNED device_revoked is an untrusted network failure: never Revoked
        SupervisorFixture fx2 = NewSupervisorFixture();
        SeedIdentity(fx2, SupIdentity("user-a", 1, 100, 5));
        fx2.Supervisor.Start();
        fx2.Wire.Requests[0].Complete(Signed200(AttemptOf(fx2, 0), CallOf(fx2, 0), TransportWallBase, "pol-ready-01", 41));
        for (int i = 0; i < 3; i++)
        {
            FireScheduler(fx2);
            int index = fx2.Wire.Requests.Count - 1;
            fx2.Wire.Requests[index].Complete(UnsignedError(AttemptOf(fx2, index), 403, "device_revoked"));
            Expect(fx2.Supervisor.State != WatchV1SupervisorState.Revoked,
                "an unsigned device_revoked entered Revoked");
        }
        Expect(fx2.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "three unsigned device_revoked responses did not take the bounded failure path");
        fx2.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_ValidDeviceRevokedEntersRevokedAndStopsRequests");
    }

    private static void Supervisor_UnresolvedDoesNotChurnIdentityAndAlerts()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the seed 200 did not reach Watching");
        Expect(fx.IdentityStore.Saves == 0, "a same-identity restart persisted an identity record");
        int savesBefore = fx.CacheStore.Saves;

        // the source goes UNRESOLVED: no advance, no persist, no pending churn
        fx.IdentitySource.Unresolved = true;
        fx.Uptime.Ms += 1000;
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Supervisor.UnresolvedReadCount == 1,
            "the unresolved read was not counted: " + fx.Supervisor.UnresolvedReadCount);
        Expect(fx.IdentityStore.Saves == 0, "an unresolved read advanced/persisted the identity");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching,
            "an unresolved read changed the supervisor state");
        Expect(fx.Supervisor.CurrentIdentity.IdentityGeneration == 5,
            "an unresolved read changed the identity fence");
        fx.Uptime.Ms += 1000;
        Expect(fx.Supervisor.CurrentUnresolvedDurationMs >= 1000,
            "the continuous unresolved duration was not tracked");
        long unresolvedStart = fx.Uptime.Ms;

        // more unresolved session changes: counted, still no churn, still no alarm
        for (int i = 0; i < 2; i++)
        {
            fx.Uptime.Ms += 60000;
            fx.Supervisor.OnIdentityChanged();
        }
        Expect(fx.Supervisor.UnresolvedReadCount == 3, "the unresolved counter did not advance");
        Expect(fx.IdentityStore.Saves == 0, "unresolved reads advanced/persisted the identity");
        Expect(fx.Log.Alarms.Count == 0, "the unresolved alarm fired before 5 minutes");

        // crossing 5 minutes of CONTINUOUS unresolved: exactly ONE alarm
        fx.Uptime.Ms = unresolvedStart + 300000;
        FireScheduler(fx);
        Expect(fx.Log.Alarms.Count == 1,
            "crossing 5 continuous unresolved minutes did not raise exactly one alarm: " + fx.Log.Alarms.Count);
        fx.Uptime.Ms += 600000;
        fx.Supervisor.OnIdentityChanged();
        fx.Uptime.Ms += 600000;
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Log.Alarms.Count == 1, "a continuous unresolved interval re-alarmed");
        Expect(fx.CacheStore.Saves == savesBefore, "unresolved reads churned the SafeBaseline");

        // resolving ends the interval; a SECOND continuous interval may alert once more
        fx.IdentitySource.Unresolved = false;
        fx.Uptime.Ms += 1000;
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Supervisor.CurrentUnresolvedDurationMs == 0,
            "a resolved read did not end the unresolved interval");
        fx.IdentitySource.Unresolved = true;
        fx.Uptime.Ms += 1000;
        fx.Supervisor.OnIdentityChanged();
        long secondStart = fx.Uptime.Ms;
        fx.Uptime.Ms = secondStart + 300000;
        FireScheduler(fx);
        Expect(fx.Log.Alarms.Count == 2,
            "a second continuous unresolved interval did not raise its own alarm: " + fx.Log.Alarms.Count);
        fx.IdentitySource.Unresolved = false;
        fx.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_UnresolvedDoesNotChurnIdentityAndAlerts");
    }

    private static void Supervisor_AdvanceRetriesUntilGenerationIncreases()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        int savesBefore = fx.CacheStore.Saves;
        int requestsBefore = fx.Wire.Requests.Count;

        // a signed endpoint_rebind_required confirms an endpoint change the local source
        // cannot observe: the forced Advance must retry until the generation increases.
        // The source is UNRESOLVED at the completion: the advance retries with backoff.
        fx.IdentitySource.Unresolved = true;
        fx.Wire.Requests[0].Complete(
            SignedError(AttemptOf(fx, 0), CallOf(fx, 0), 409, "endpoint_rebind_required", TransportWallBase, 0));
        Expect(fx.Wire.Requests.Count == requestsBefore,
            "an unresolved forced advance built a new request");
        long arm1 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(arm1 == 1000, "the first advance retry did not use the shared 1 s backoff: " + arm1);
        fx.Uptime.Ms += arm1;
        FireScheduler(fx);
        Expect(fx.Wire.Requests.Count == requestsBefore, "an unresolved advance retry built a new request");
        Expect(fx.CacheStore.Saves == savesBefore, "an unresolved advance wrote the SafeBaseline");
        long arm2 = fx.Scheduler.ArmedDelays[fx.Scheduler.ArmedDelays.Count - 1];
        Expect(arm2 == 2000, "the second advance retry did not use the shared 2 s backoff: " + arm2);
        Expect(fx.IdentityStore.Saves == 0, "an unresolved forced advance persisted the identity");

        // the source resolves with a NEW identity: the generation ACTUALLY increases,
        // the SafeBaseline is written BEFORE the new-identity request
        fx.IdentitySource.Unresolved = false;
        fx.IdentitySource.Current = SupIdentity("user-b", 1, 200, 5);
        fx.Uptime.Ms += arm2;
        FireScheduler(fx);
        Expect(fx.Wire.Requests.Count == requestsBefore + 1,
            "the resolved forced advance did not begin the new-identity request");
        string baselineEvent = fx.Events[fx.Events.Count - 2];
        string requestEvent = fx.Events[fx.Events.Count - 1];
        Expect(baselineEvent.StartsWith("cache-save:", StringComparison.Ordinal),
            "the forced advance did not write the baseline before the request: " + baselineEvent);
        // Fix round 1 (C1): the POST common fields moved from the URL into the JSON body, so the
        // event URL names the rebind endpoint and the generation is asserted from the body below.
        Expect(requestEvent.StartsWith("request:", StringComparison.Ordinal)
            && requestEvent.IndexOf("/api/devices/rebind", StringComparison.Ordinal) >= 0,
            "the forced advance request did not ride the rebind endpoint: " + requestEvent);
        WatchV1CacheSnapshot pending = VerifiedCache(fx);
        Expect(pending.State == WatchV1CacheState.IdentityPending && pending.IdentityGeneration == 6,
            "the forced advance did not write the generation-6 pending baseline");

        // the new identity converges ready (Task 11: the post-advance request rides the POST
        // rebind op; its scripted request stream delivers the body before the response)
        fx.Wire.Requests[requestsBefore].DeliverStream();
        string rebindBody = Encoding.UTF8.GetString(fx.Wire.Requests[requestsBefore].WrittenBody);
        Expect(WatchBodyNumber(rebindBody, "identityGeneration") == 6,
            "the forced advance rebind body did not carry the increased generation");
        fx.Wire.Requests[requestsBefore].Complete(
            Signed200(AttemptOf(fx, requestsBefore), CallOf(fx, requestsBefore), TransportWallBase + 90000, "pol-rebind-01", 43));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching,
            "the rebind 200 did not clear identity-pending");
        fx.Supervisor.Stop();
        Console.WriteLine("PASS Supervisor_AdvanceRetriesUntilGenerationIncreases");
    }

    /// <summary>
    /// The 24-hour deterministic simulation: a scripted clock over one day, ~1000+
    /// identity/network events (15 identity switches, maintenance/credential/invalid
    /// bursts, a 429, a signed rebind, watch-owned conflicts, network failures, late
    /// superseded completions), asserting all along: at most one ACTIVE policy
    /// operation, every armed delay positive (no tight loop), the fence generation and
    /// the watch high-water never regress, identity-pending ALWAYS holds the exact
    /// fixed SafeBaseline, and stale callbacks never rewrite anything.
    /// </summary>
    private static void Supervisor_TwentyFourHourSimulationHoldsInvariants()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        string[] users = new string[] { "user-a", "user-b", "user-c" };
        long[] logons = new long[] { 100, 200, 300 };
        SeedIdentity(fx, SupIdentity(users[0], 1, logons[0], 1));
        fx.Supervisor.Start();

        uint prng = 20261113U;
        long dayMs = 86400000L;
        long clock = 0;
        fx.Uptime.Ms = 0;
        long rev = 100;
        long networkEvents = 0;
        long identityEvents = 0;
        long lastHighWater = 0;
        long lastGeneration = 0;
        long minArm = long.MaxValue;
        long maxArms = 0;
        List<long> completionAt = new List<long>(8192);
        List<bool> delivered = new List<bool>(8192);

        // identity switches every 90 minutes (15 switches cycle a -> b -> c -> a)
        long switchEvery = 5400000L;
        int switchIndex = 0;
        int userIndex = 0;
        // forced completion bursts: (time, kind, count)
        long[] burstTime = new long[] { 3600000L, 25200000L, 39600000L, 46800000L, 61200000L, 68400000L, 79200000L };
        int[] burstKind = new int[] { 1, 2, 3, 4, 5, 6, 7 };
        int[] burstCount = new int[] { 3, 10, 2, 1, 3, 1, 1 };
        int burstIndex = 0;
        int burstRemaining = 0;
        int currentBurst = 0;

        while (clock < dayMs)
        {
            // bookkeeping: every NEW wire request gets a scripted completion time
            while (completionAt.Count < fx.Wire.Requests.Count)
            {
                ScriptedRequest request = fx.Wire.Requests[completionAt.Count];
                prng = prng * 1664525U + 1013904223U;
                long latency = IsWatchRequest(request)
                    ? 25000 + (long)(prng % 5000U)
                    : 400 + (long)(prng % 900U);
                completionAt.Add(clock + latency);
                delivered.Add(false);
            }
            for (int i = 0; i < fx.Scheduler.ArmedDelays.Count; i++)
            {
                if (fx.Scheduler.ArmedDelays[i] < minArm) minArm = fx.Scheduler.ArmedDelays[i];
            }
            maxArms = Math.Max(maxArms, fx.Scheduler.ArmedDelays.Count);

            // invariants (checked after every driving action)
            int active = 0;
            for (int i = 0; i < fx.Wire.Requests.Count; i++)
                if (!delivered[i] && fx.Wire.Requests[i].Aborts == 0) active++;
            Expect(active <= 1, "CONCURRENT policy operations in flight: " + active);
            WatchV1CacheSnapshot snap = VerifiedCache(fx);
            if (fx.Supervisor.State == WatchV1SupervisorState.IdentityPending)
            {
                Expect(snap != null && snap.State == WatchV1CacheState.IdentityPending,
                    "identity-pending without a pending cache wire");
                Expect(string.Equals(snap.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
                    "identity-pending did not hold the exact fixed SafeBaseline");
            }
            if (snap != null)
            {
                Expect(snap.HighWaterRev >= lastHighWater, "the watch high-water regressed");
                lastHighWater = Math.Max(lastHighWater, snap.HighWaterRev);
            }
            long generation = fx.Supervisor.CurrentIdentity == null ? 0 : fx.Supervisor.CurrentIdentity.IdentityGeneration;
            Expect(generation >= lastGeneration, "the identity fence generation regressed");
            lastGeneration = generation;

            // the next event: earliest of a scripted completion, a due action, an episode
            long nextCompletion = long.MaxValue;
            int nextCompletionIndex = -1;
            for (int i = 0; i < completionAt.Count; i++)
            {
                if (!delivered[i] && completionAt[i] < nextCompletion) { nextCompletion = completionAt[i]; nextCompletionIndex = i; }
            }
            long nextDue = fx.Scheduler.Armed ? fx.Scheduler.DueAtMs : long.MaxValue;
            long nextSwitch = switchIndex < 15 ? (switchIndex + 1) * switchEvery : long.MaxValue;
            long nextBurst = burstIndex < burstTime.Length ? burstTime[burstIndex] : long.MaxValue;
            long nextEvent = Math.Min(nextCompletion, Math.Min(nextDue, Math.Min(nextSwitch, nextBurst)));
            if (nextEvent >= dayMs) { clock = dayMs; fx.Uptime.Ms = clock; break; }
            clock = nextEvent;
            fx.Uptime.Ms = clock;

            if (nextEvent == nextSwitch)
            {
                switchIndex++;
                userIndex = (userIndex + 1) % 3;
                fx.IdentitySource.Current = SupIdentity(users[userIndex], 1, logons[userIndex], 1);
                fx.Supervisor.OnIdentityChanged();
                identityEvents++;
            }
            else if (nextEvent == nextBurst)
            {
                burstRemaining = burstCount[burstIndex];
                currentBurst = burstKind[burstIndex] + 100;
                burstIndex++;
            }
            else if (nextEvent == nextDue)
            {
                FireScheduler(fx);
            }
            else
            {
                // deliver the scripted completion for request nextCompletionIndex
                int index = nextCompletionIndex;
                delivered[index] = true;
                networkEvents++;
                ScriptedRequest request = fx.Wire.Requests[index];
                WatchV1Attempt attempt = AttemptOf(fx, index);
                WatchV1TransportCall call = CallOf(fx, index);
                // Task 11: an endpoint-rebind pending cycle rides the POST rebind op - the
                // scripted request stream must deliver the body before the response completes.
                if (string.Equals(request.Method, "POST", StringComparison.Ordinal)) request.DeliverStream();
                // forced completion bursts use kinds 101..107; the prng mix uses 0..99
                int kind = 0;
                if (burstRemaining > 0)
                {
                    kind = currentBurst;
                    burstRemaining--;
                    if (burstRemaining == 0) currentBurst = 0;
                }
                else
                {
                    prng = prng * 1664525U + 1013904223U;
                    kind = (int)((prng >> 8) % 100U);
                }
                bool pendingTuple = call.AppliedTuple.EffectiveRev == 0;
                if (kind >= 101 && kind <= 107)
                {
                    switch (kind)
                    {
                        case 101:
                            request.Complete(SignedError(attempt, call, 503, "maintenance", TransportWallBase + clock, 0));
                            break;
                        case 102:
                            request.Complete(UnsignedError(attempt, 401, "unknown_key"));
                            break;
                        case 103:
                            request.Complete(Signed200TamperedBody(attempt, call, TransportWallBase + clock, "pol-sim-tamper", rev));
                            break;
                        case 104:
                            request.Complete(SignedError(attempt, call, 429, "overloaded", TransportWallBase + clock, 7000));
                            break;
                        case 105:
                            request.Fail(new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
                            break;
                        case 106:
                            request.Complete(SignedError(attempt, call, 409, "endpoint_rebind_required", TransportWallBase + clock, 0));
                            break;
                        default:
                            request.Complete(SignedError(attempt, call, 409, "watch_owned", TransportWallBase + clock, 0));
                            break;
                    }
                }
                else if (kind >= 90 && !pendingTuple)
                {
                    request.Fail(new WebException("unreachable", null, WebExceptionStatus.ConnectFailure, null));
                }
                else if (IsVersionRequest(request))
                {
                    // /api/policy/version: mostly same-tuple health; a pending (empty) tuple
                    // always answers with the real tuple so the full-policy fetch converges
                    if (pendingTuple || kind < 10)
                    {
                        rev++;
                        string newPolicyId = "pol-sim-" + rev.ToString(CultureInfo.InvariantCulture);
                        request.Complete(Version200Tuple(attempt, call, TransportWallBase + clock,
                            newPolicyId, rev, ModelHashFor(newPolicyId)));
                    }
                    else
                    {
                        request.Complete(Version200(attempt, call, TransportWallBase + clock));
                    }
                }
                else if (pendingTuple || kind < 15)
                {
                    // watch / full-policy: a 200 with a new revision for pending (empty-tuple)
                    // requests and 15% of ready watches; healthy 204 otherwise
                    rev++;
                    string newPolicyId = "pol-sim-" + rev.ToString(CultureInfo.InvariantCulture);
                    request.Complete(Signed200(attempt, call, TransportWallBase + clock, newPolicyId, rev));
                }
                else
                {
                    request.Complete(Signed204(attempt, call, TransportWallBase + clock));
                }
            }
        }

        Expect(fx.Uptime.Ms >= dayMs, "the simulation did not cover 24 hours: " + fx.Uptime.Ms);
        Expect(networkEvents + identityEvents >= 1000,
            "the simulation exercised only " + (networkEvents + identityEvents) + " identity/network events");
        Expect(identityEvents >= 15, "the simulation exercised only " + identityEvents + " identity events");
        Expect(minArm >= 1, "a scheduled action armed a non-positive delay (tight loop): min=" + minArm);
        Expect(fx.Wire.Requests.Count >= 100 && fx.Wire.Requests.Count <= 60000,
            "the request volume over 24 h was not in a sane envelope: " + fx.Wire.Requests.Count);
        int abortedLate = 0;
        for (int i = 0; i < fx.Wire.Requests.Count; i++)
            if (fx.Wire.Requests[i].Aborts > 0) abortedLate++;
        Expect(fx.Supervisor.StaleDropCount >= 10,
            "late superseded completions were never delivered: stale drops=" + fx.Supervisor.StaleDropCount
            + " abortedRequests=" + abortedLate + " requests=" + fx.Wire.Requests.Count);
        Expect(lastHighWater >= 1, "the 24 h simulation never converged a ready policy");

        // stopping the supervisor: the in-flight request is aborted, its completion is
        // shutdown bookkeeping, and nothing ever reconnects
        int requestsAtStop = fx.Wire.Requests.Count;
        fx.Supervisor.Stop();
        for (int i = 0; i < fx.Wire.Requests.Count; i++)
        {
            if (fx.Wire.Requests[i].Aborts > 0 && !delivered[i])
            {
                delivered[i] = true;
                fx.Wire.Requests[i].Fail(new WebException("stopped", null, WebExceptionStatus.RequestCanceled, null));
            }
        }
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Stopped, "Stop did not enter Stopped after the simulation");
        fx.Uptime.Ms += 3600000;
        FireScheduler(fx);
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Wire.Requests.Count == requestsAtStop,
            "the stopped supervisor reconnected after the simulation");
        Console.WriteLine("PASS Supervisor_TwentyFourHourSimulationHoldsInvariants"
            + " (requests=" + fx.Wire.Requests.Count + ", events=" + (networkEvents + identityEvents)
            + ", stale-drops=" + fx.Supervisor.StaleDropCount + ")");
    }

    // ============== Task 11: Service heartbeat reporter and endpoint rebind unlock ==============

    /// <summary>
    /// One Task 11 heartbeat reporter over the supervisor fixture: its OWN scripted wire (the
    /// supervisor's policy wire is untouched), its OWN transport factory instance, its OWN one-shot
    /// scheduler, and the supervisor's stores/clocks/random source. Attaching happens in the
    /// constructor, exactly like the Task 13 bundle gate will wire it in production.
    /// </summary>
    private sealed class ReporterFixture
    {
        internal readonly SupervisorFixture Fx;
        internal readonly ScriptedWire Wire;
        internal readonly SupervisorTransportFactory TransportFactory;
        internal readonly ScriptSchedulerFactory SchedulerFactory;
        internal readonly WatchV1HeartbeatReporter Reporter;

        internal ScriptScheduler Scheduler { get { return SchedulerFactory.Scheduler; } }
        internal RecordingTransport Transport
        {
            get { return TransportFactory.Transports[TransportFactory.Transports.Count - 1]; }
        }

        internal ReporterFixture()
        {
            Fx = NewSupervisorFixture();
            RecordingWire wire = new RecordingWire(Fx.Events);
            Wire = wire.Inner;
            // Fix round 1 (I2): the reporter's transport shares the SUPERVISOR'S process identity -
            // one clientWatchId and one globally increasing requestSeq for the whole process.
            TransportFactory = new SupervisorTransportFactory(wire, Fx.Wall, Fx.Time, Fx.Process);
            SchedulerFactory = new ScriptSchedulerFactory(Fx.Uptime);
            Reporter = new WatchV1HeartbeatReporter(Fx.Supervisor,
                "http://127.254.1.7:8788", TransportFactory, Fx.Credentials, Fx.CacheReader,
                Fx.Uptime, Fx.Random, SchedulerFactory, Fx.Log);
            Fx.Supervisor.AttachHeartbeatReporter(Reporter);
        }
    }

    /// <summary>Advances the scripted clock to the reporter's armed due time and fires it.</summary>
    private static void FireReporterScheduler(ReporterFixture rfx)
    {
        if (!rfx.Scheduler.Armed) return;
        if (rfx.Fx.Uptime.Ms < rfx.Scheduler.DueAtMs) rfx.Fx.Uptime.Ms = rfx.Scheduler.DueAtMs;
        rfx.Scheduler.Fire();
    }

    /// <summary>String extractor for the reporter's compact POST bodies (single-level JSON).</summary>
    private static string WatchBodyText(string json, string key)
    {
        int index = json.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
        if (index < 0) return null;
        index += key.Length + 3;
        if (index >= json.Length || json[index] != '"') return null;
        index++;
        StringBuilder value = new StringBuilder();
        while (index < json.Length)
        {
            char c = json[index++];
            if (c == '"') return value.ToString();
            if (c == '\\' && index < json.Length)
            {
                char escape = json[index++];
                switch (escape)
                {
                    case '"': value.Append('"'); break;
                    case '\\': value.Append('\\'); break;
                    case '/': value.Append('/'); break;
                    case 'n': value.Append('\n'); break;
                    case 'r': value.Append('\r'); break;
                    case 't': value.Append('\t'); break;
                    case 'u':
                        if (index + 4 > json.Length) return null;
                        value.Append((char)Convert.ToInt32(json.Substring(index, 4), 16));
                        index += 4;
                        break;
                    default: return null;
                }
                continue;
            }
            value.Append(c);
        }
        return null;
    }

    /// <summary>Number extractor for the reporter's compact POST bodies (strict Int64 text).</summary>
    private static long WatchBodyNumber(string json, string key)
    {
        int index = json.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
        if (index < 0) throw new Exception("missing body number: " + key);
        index += key.Length + 3;
        int end = index;
        while (end < json.Length && ((json[end] >= '0' && json[end] <= '9') || json[end] == '-')) end++;
        return WatchV1StrictJson.Int64(json.Substring(index, end - index));
    }

    private static void Heartbeat_InitialReadyHeartbeatWithin2Seconds()
    {
        ReporterFixture rfx = new ReporterFixture();
        SupervisorFixture fx = rfx.Fx;
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        // identity-pending first: the baseline is written before the first watch (Task 10)
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "a fresh device did not start identity-pending");

        // the reporter started at ENGAGE: its startup beat is armed within the 2 s ready window
        Expect(rfx.Reporter.Running, "the reporter did not start when the supervisor engaged");
        Expect(rfx.Scheduler.Armed, "the reporter did not arm its startup beat");
        long startupDelay = rfx.Scheduler.CurrentDelay;
        Expect(startupDelay > 0 && startupDelay <= WatchV1HeartbeatReporter.StartupWindowMaxMs,
            "the startup beat is not armed within (0, " + WatchV1HeartbeatReporter.StartupWindowMaxMs
            + "] ms: " + startupDelay);

        // converge to ready, then fire the startup beat
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the pending watch did not converge");
        WatchV1CacheSnapshot ready = VerifiedCache(fx);
        Expect(ready.State == WatchV1CacheState.Ready && ready.EffectiveRev == 41,
            "the ready cache was not written before the heartbeat");

        FireReporterScheduler(rfx);
        Expect(rfx.Wire.Requests.Count == 1, "the startup beat did not start exactly one wire request");
        ScriptedRequest beat = rfx.Wire.Requests[0];
        Expect(string.Equals(beat.Method, "POST", StringComparison.Ordinal),
            "the heartbeat request is not a POST: " + beat.Method);
        // Fix round 1 (C1/spec 6.1): a POST carries ALL common fields in the JSON top level -
        // the URL is ONLY the base + path (no query), the body carries the correlation triple.
        Expect(string.Equals(beat.Url, "http://127.254.1.7:8788/api/clients/heartbeat",
                StringComparison.Ordinal),
            "the heartbeat POST URL is not the bare endpoint path: " + beat.Url);
        Expect(beat.ContentTypeValue == "application/json; charset=utf-8",
            "the heartbeat POST lost its JSON content type");
        beat.DeliverStream();   // the scripted request stream: the transport writes the body on close

        // the body maps the VERIFIED ready cache tuple exactly (spec 9.1) and carries the
        // attempt-derived correlation fields the transport allocated for this beat
        WatchV1Attempt beatAttempt = rfx.Transport.Attempts[0];
        string bodyText = Encoding.UTF8.GetString(beat.WrittenBody);
        Expect(WatchBodyText(bodyText, "clientWatchId") == beatAttempt.ClientWatchId,
            "the heartbeat body lost the process clientWatchId");
        Expect(WatchBodyText(bodyText, "requestId") == beatAttempt.Id,
            "the heartbeat body lost the attempt requestId");
        Expect(WatchBodyNumber(bodyText, "requestSeq") == beatAttempt.RequestSeq,
            "the heartbeat body lost the attempt requestSeq");
        Expect(WatchBodyText(bodyText, "policyId") == "pol-ready-01",
            "the heartbeat policyId is not the ready cache policyId");
        Expect(WatchBodyNumber(bodyText, "appliedRev") == 41,
            "the heartbeat appliedRev is not the ready cache effectiveRev");
        Expect(WatchBodyText(bodyText, "appliedHash") == ModelHashFor("pol-ready-01"),
            "the heartbeat appliedHash is not the ready cache effectiveHash");
        Expect(WatchBodyText(bodyText, "policyProtocol") == "watch-v1",
            "the heartbeat policyProtocol is not watch-v1");
        Expect(WatchBodyNumber(bodyText, "cacheSeq") == ready.CacheSeq,
            "the heartbeat cacheSeq is not the verified cache sequence");
        Expect(WatchBodyText(bodyText, "identityState") == "ready",
            "the heartbeat identityState is not the cache state");
        Expect(WatchBodyText(bodyText, "identityHash") == ready.IdentityHash,
            "the heartbeat identityHash is not the cache identity hash");
        Expect(WatchBodyText(bodyText, "agentCapabilities").IndexOf(
            "policyWatchV1", StringComparison.Ordinal) >= 0,
            "the heartbeat capabilities lost policyWatchV1");
        long interval = WatchBodyNumber(bodyText, "heartbeatIntervalMs");
        Expect(interval >= WatchV1HeartbeatReporter.LegacyIntervalMinMs
            && interval <= WatchV1HeartbeatReporter.LegacyIntervalMaxMs,
            "the reported interval is not the legacy 4500..6000 ms base: " + interval);
        Expect(WatchBodyNumber(bodyText, "identityGeneration") == 5,
            "the heartbeat body lost the fence generation");
        Expect(WatchBodyNumber(bodyText, "sessionId") == 1 && WatchBodyNumber(bodyText, "logonId") == 100,
            "the heartbeat body lost the session identity");
        Expect(WatchBodyText(bodyText, "deviceId") == "PC-001" && WatchBodyText(bodyText, "username") == "user-a",
            "the heartbeat body lost the identity fields");

        // the signed 204 ack: the next round is armed with the LEGACY interval (no negotiation yet)
        WatchV1TransportCall beatCall = rfx.Transport.Calls[0];
        beat.Complete(Signed204(beatAttempt, beatCall, TransportWallBase + 1000));
        Expect(rfx.Scheduler.Armed, "the successful heartbeat did not arm the next round");
        long roundDelay = rfx.Scheduler.CurrentDelay;
        Expect(roundDelay >= WatchV1HeartbeatReporter.LegacyIntervalMinMs
            && roundDelay <= WatchV1HeartbeatReporter.LegacyIntervalMaxMs,
            "the next heartbeat round is not the legacy 4500..6000 ms interval: " + roundDelay);

        // the reporter rides an INDEPENDENT transport instance (its own in-flight attempt) but
        // SHARES the process identity (fix round 1 I2): one clientWatchId for the whole process.
        Expect(fx.TransportFactory.Transports.Count == 1 && rfx.TransportFactory.Transports.Count == 1,
            "the reporter did not build its own transport instance");
        Expect(string.Equals(rfx.Transport.Correlation.ClientWatchId,
            fx.Transport.Correlation.ClientWatchId, StringComparison.Ordinal),
            "the heartbeat channel did not share the process clientWatchId with the policy channel");
        Expect(fx.Wire.Requests.Count == 2,
            "the heartbeat round disturbed the supervisor's policy cycle");
        Console.WriteLine("PASS Heartbeat_InitialReadyHeartbeatWithin2Seconds");
    }

    private static void Heartbeat_PendingReportMapsBaselineAndBackoffIsIndependent()
    {
        ReporterFixture rfx = new ReporterFixture();
        SupervisorFixture fx = rfx.Fx;
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        WatchV1CacheSnapshot pending = VerifiedCache(fx);
        Expect(pending != null && pending.State == WatchV1CacheState.IdentityPending,
            "the pending baseline was not written before the heartbeat");

        // the startup beat while IDENTITY-PENDING: the report maps the SafeBaseline state (applied 0/empty)
        FireReporterScheduler(rfx);
        ScriptedRequest beat = rfx.Wire.Requests[0];
        beat.DeliverStream();   // the scripted request stream: the transport writes the body on close
        string pendingBody = Encoding.UTF8.GetString(beat.WrittenBody);
        Expect(WatchBodyText(pendingBody, "identityState") == "identity-pending",
            "the pending heartbeat did not report identity-pending");
        Expect(WatchBodyText(pendingBody, "policyId") == "" && WatchBodyNumber(pendingBody, "appliedRev") == 0
            && WatchBodyText(pendingBody, "appliedHash") == "",
            "the pending heartbeat did not report the empty applied tuple");
        Expect(WatchBodyNumber(pendingBody, "cacheSeq") == pending.CacheSeq,
            "the pending heartbeat lost the baseline cacheSeq");
        Expect(WatchBodyText(pendingBody, "identityHash") == pending.IdentityHash,
            "the pending heartbeat lost the baseline identityHash");
        Expect(WatchBodyText(pendingBody, "policyProtocol") == "watch-v1",
            "the pending heartbeat reported a legacy protocol");

        // a NETWORK failure: the reporter backs off on its OWN ladder, the policy path is untouched
        int policyRequests = fx.Wire.Requests.Count;
        beat.Fail(new WebException("heartbeat network failure"));
        Expect(rfx.Reporter.ConsecutiveFailures == 1,
            "the heartbeat failure was not counted on the reporter's own ladder");
        Expect(rfx.Scheduler.Armed, "the heartbeat failure did not arm the independent backoff");
        long backoff = rfx.Scheduler.CurrentDelay;
        Expect(backoff >= 800 && backoff <= 1200,
            "the first heartbeat backoff is not the 1000 ms +-20% ladder step: " + backoff);
        Expect(fx.Wire.Requests.Count == policyRequests,
            "the heartbeat failure disturbed the supervisor's policy cycle");

        // the backoff beat now reports the CONVERGED state: the 204 restores the legacy interval
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the pending watch did not converge");
        FireReporterScheduler(rfx);
        ScriptedRequest retryBeat = rfx.Wire.Requests[1];
        retryBeat.DeliverStream();
        string retryBody = Encoding.UTF8.GetString(retryBeat.WrittenBody);
        Expect(WatchBodyText(retryBody, "identityState") == "ready",
            "the retried heartbeat did not report the converged state");
        Expect(WatchBodyNumber(retryBody, "appliedRev") == 41,
            "the retried heartbeat lost the applied tuple");
        retryBeat.Complete(Signed204(rfx.Transport.Attempts[1], rfx.Transport.Calls[1], TransportWallBase + 2000));
        Expect(rfx.Reporter.ConsecutiveFailures == 0, "the successful heartbeat did not reset the failure chain");
        long restored = rfx.Scheduler.CurrentDelay;
        Expect(restored >= WatchV1HeartbeatReporter.LegacyIntervalMinMs
            && restored <= WatchV1HeartbeatReporter.LegacyIntervalMaxMs,
            "the post-recovery heartbeat round left the legacy interval: " + restored);
        Console.WriteLine("PASS Heartbeat_PendingReportMapsBaselineAndBackoffIsIndependent");
    }

    private static void Heartbeat_DeviceRevokedStopsReporterAndPolicyRequests()
    {
        ReporterFixture rfx = new ReporterFixture();
        SupervisorFixture fx = rfx.Fx;
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the supervisor did not converge");

        // the startup beat answers with a signed 403 device_revoked: the INDEPENDENT heartbeat path
        // stops the reporter AND the supervisor's policy requests immediately (spec 6.4).
        FireReporterScheduler(rfx);
        ScriptedRequest beat = rfx.Wire.Requests[0];
        beat.DeliverStream();
        beat.Complete(SignedError(rfx.Transport.Attempts[0], rfx.Transport.Calls[0],
            403, "device_revoked", TransportWallBase + 1000, 0));
        Expect(rfx.Reporter.Stopped, "the revoked heartbeat did not stop the reporter");
        Expect(!rfx.Scheduler.Armed, "the stopped reporter armed another beat");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Revoked,
            "the revoked heartbeat did not stop the supervisor's policy path");
        Expect(fx.Wire.Requests[1].Aborts == 1,
            "the reporter-triggered revocation did not abort the in-flight policy request");
        WatchV1CacheSnapshot revoked = VerifiedCache(fx);
        Expect(revoked != null && revoked.State == WatchV1CacheState.Revoked,
            "the reporter-triggered revocation did not write the revoked SafeBaseline");
        Expect(string.Equals(revoked.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "the revoked SafeBaseline is not the exact frozen wire");
        Expect(revoked.HighWaterRev == 41, "the revoked SafeBaseline lost the watch high-water");

        // nothing reconnects: neither the policy path nor the reporter
        int requestsAtRevoked = fx.Wire.Requests.Count;
        int beatsAtRevoked = rfx.Wire.Requests.Count;
        fx.Uptime.Ms += 3600000;
        FireScheduler(fx);
        FireReporterScheduler(rfx);
        Expect(fx.Wire.Requests.Count == requestsAtRevoked, "the revoked supervisor reconnected");
        Expect(rfx.Wire.Requests.Count == beatsAtRevoked, "the revoked reporter sent another beat");
        Console.WriteLine("PASS Heartbeat_DeviceRevokedStopsReporterAndPolicyRequests");
    }

    private static void Heartbeat_RebindFlowUnlocksEndpointChange()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-a", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the supervisor did not converge");

        // the server confirms the endpoint change with a signed 409 endpoint_rebind_required
        fx.Wire.Requests[1].Complete(SignedError(AttemptOf(fx, 1), CallOf(fx, 1),
            409, "endpoint_rebind_required", TransportWallBase + 1000, 0));
        // the local advance: generation 6 persisted, the SafeBaseline written, then the REBIND op
        Expect(fx.IdentityStore.Record.IdentityGeneration == 6,
            "the endpoint_rebind_required did not persist the local generation advance");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "the endpoint_rebind_required did not enter identity-pending");
        WatchV1CacheSnapshot baseline = VerifiedCache(fx);
        Expect(baseline.State == WatchV1CacheState.IdentityPending
            && string.Equals(baseline.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "the endpoint rebind pending state lost the SafeBaseline");
        Expect(fx.Wire.Requests.Count == 3, "the endpoint rebind did not start exactly one new operation");
        ScriptedRequest rebind = fx.Wire.Requests[2];
        Expect(string.Equals(rebind.Method, "POST", StringComparison.Ordinal),
            "the endpoint rebind retry was not a POST: " + rebind.Method);
        // Fix round 1 (C1/spec 6.1): a POST carries ALL common fields in the JSON body - the URL
        // is ONLY the base + path.
        Expect(string.Equals(rebind.Url, "http://127.254.1.7:8788/api/devices/rebind",
                StringComparison.Ordinal),
            "the rebind POST URL is not the bare endpoint path: " + rebind.Url);
        rebind.DeliverStream();   // the scripted request stream: the transport writes the body on close
        string rebindBody = Encoding.UTF8.GetString(rebind.WrittenBody);
        WatchV1Attempt rebindAttempt = AttemptOf(fx, 2);
        Expect(WatchBodyText(rebindBody, "clientWatchId") == rebindAttempt.ClientWatchId,
            "the rebind body lost the process clientWatchId");
        Expect(WatchBodyText(rebindBody, "requestId") == rebindAttempt.Id,
            "the rebind body lost the attempt requestId");
        Expect(WatchBodyNumber(rebindBody, "requestSeq") == rebindAttempt.RequestSeq,
            "the rebind body lost the attempt requestSeq");
        Expect(WatchBodyNumber(rebindBody, "identityGeneration") == 6,
            "the rebind body lost the advanced generation");
        Expect(WatchBodyNumber(rebindBody, "effectiveRev") == 0 && WatchBodyText(rebindBody, "policyId") == ""
            && WatchBodyText(rebindBody, "effectiveHash") == "",
            "the rebind body did not carry the empty pending tuple");
        Expect(WatchBodyText(rebindBody, "deviceId") == "PC-001",
            "the rebind body lost the device identity");

        // the approved rebind answers the FULL effective snapshot: ready written with source=rebind,
        // the pending rebind unlocks, and the normal watch cycle resumes with the applied tuple
        rebind.Complete(Signed200(AttemptOf(fx, 2), CallOf(fx, 2), TransportWallBase + 2000, "pol-after-rebind", 42));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching,
            "the successful rebind did not clear identity-pending");
        WatchV1CacheSnapshot readyAfter = VerifiedCache(fx);
        Expect(readyAfter.State == WatchV1CacheState.Ready && readyAfter.EffectiveRev == 42,
            "the rebind 200 did not write the ready cache");
        Expect(string.Equals(readyAfter.Source, "rebind", StringComparison.Ordinal),
            "the rebind ready cache lost its rebind source");
        Expect(fx.Wire.Requests.Count == 4, "the successful rebind did not resume the watch cycle");
        Expect(fx.Wire.Requests[3].Url.IndexOf("/api/policy/watch?", StringComparison.Ordinal) >= 0,
            "the post-rebind operation was not a watch");
        Expect(fx.Wire.Requests[3].Url.IndexOf("effectiveRev=42&", StringComparison.Ordinal) >= 0,
            "the post-rebind watch lost the newly applied tuple");
        Expect(fx.Wire.Requests[3].Url.IndexOf("identityGeneration=6", StringComparison.Ordinal) >= 0,
            "the post-rebind watch lost the advanced generation");
        Console.WriteLine("PASS Heartbeat_RebindFlowUnlocksEndpointChange");
    }

    private static void Heartbeat_RebindRefusalHoldsPendingBaseline()
    {
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        fx.Wire.Requests[0].Complete(Signed200(AttemptOf(fx, 0), CallOf(fx, 0), TransportWallBase, "pol-a", 41));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the supervisor did not converge");

        // the endpoint change -> the local advance -> the rebind op -> the server REFUSES (no approval)
        fx.Wire.Requests[1].Complete(SignedError(AttemptOf(fx, 1), CallOf(fx, 1),
            409, "endpoint_rebind_required", TransportWallBase + 1000, 0));
        Expect(fx.Wire.Requests.Count == 3, "the endpoint rebind did not start the rebind operation");
        ScriptedRequest rebind = fx.Wire.Requests[2];
        Expect(string.Equals(rebind.Url, "http://127.254.1.7:8788/api/devices/rebind",
                StringComparison.Ordinal),
            "the endpoint rebind retry was not the bare rebind endpoint path: " + rebind.Url);
        rebind.DeliverStream();
        rebind.Complete(SignedError(AttemptOf(fx, 2), CallOf(fx, 2),
            403, "endpoint_forbidden", TransportWallBase + 2000, 0));

        // the refusal: NeedsProvisioning, the pending SafeBaseline held, bounded rebind retries
        Expect(fx.Supervisor.NeedsProvisioning,
            "the refused rebind did not mark the device NeedsProvisioning");
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending,
            "the refused rebind left identity-pending");
        WatchV1CacheSnapshot baseline = VerifiedCache(fx);
        Expect(baseline.State == WatchV1CacheState.IdentityPending
            && string.Equals(baseline.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "the refused rebind lost the pending SafeBaseline");
        Expect(fx.IdentityStore.Record.IdentityGeneration == 6,
            "the refused rebind changed the persisted generation");
        long refusalBackoff = fx.Scheduler.CurrentDelay;
        Expect(refusalBackoff >= 30000,
            "the refused rebind retried before the 30 s provisioning floor: " + refusalBackoff);

        // the retry is ANOTHER rebind - never a watch, never a bypass (spec: 不得绕过)
        FireScheduler(fx);
        Expect(fx.Wire.Requests.Count == 4, "the refused rebind did not schedule its retry");
        ScriptedRequest retry = fx.Wire.Requests[3];
        Expect(string.Equals(retry.Url, "http://127.254.1.7:8788/api/devices/rebind",
                StringComparison.Ordinal),
            "the refused rebind retried through a non-rebind endpoint: " + retry.Url);
        // refuse again: still pending, still the SafeBaseline, still bounded
        retry.DeliverStream();
        retry.Complete(SignedError(AttemptOf(fx, 3), CallOf(fx, 3),
            403, "endpoint_forbidden", TransportWallBase + 4000, 0));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.IdentityPending
            && fx.Supervisor.NeedsProvisioning,
            "the second refusal changed the pending/needs-provisioning state");
        WatchV1CacheSnapshot stillPending = VerifiedCache(fx);
        Expect(stillPending.State == WatchV1CacheState.IdentityPending
            && string.Equals(stillPending.Kv, WatchV1SafeBaseline.KvText, StringComparison.Ordinal),
            "the second refusal lost the pending SafeBaseline");
        long secondBackoff = fx.Scheduler.CurrentDelay;
        Expect(secondBackoff >= 30000,
            "the second refusal retried before the 30 s provisioning floor: " + secondBackoff);
        Console.WriteLine("PASS Heartbeat_RebindRefusalHoldsPendingBaseline");
    }

    private static void Heartbeat_ProcessIdentitySharedAcrossChannels()
    {
        ReporterFixture rfx = new ReporterFixture();
        SupervisorFixture fx = rfx.Fx;
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        // the policy channel begins its watch (attempt seq 1), the heartbeat channel arms at engage
        Expect(fx.Transport.Attempts[0].RequestSeq == 1, "the policy watch did not take requestSeq 1");

        // the heartbeat beat (attempt seq 2): BOTH in flight simultaneously
        FireReporterScheduler(rfx);
        Expect(rfx.Transport.Attempts[0].RequestSeq == 2,
            "the heartbeat beat did not take the next globally increasing requestSeq: "
            + rfx.Transport.Attempts[0].RequestSeq);
        Expect(fx.Wire.Requests.Count == 1 && rfx.Wire.Requests.Count == 1,
            "the two channels did not hold one in-flight operation each");

        // ONE process identity: both channels share the clientWatchId (fix round 1 I2 - a second
        // per-transport id would make the independent heartbeat look like a foreign owner at the
        // server's owner fencing).
        Expect(string.Equals(rfx.Transport.Correlation.ClientWatchId,
            fx.Transport.Correlation.ClientWatchId, StringComparison.Ordinal),
            "the heartbeat channel did not share the process clientWatchId");

        // the supervisor's pending flow aborts ITS OWN watch; the independent heartbeat is untouched
        fx.IdentitySource.Current = SupIdentity("user-b", 1, 200, 5);
        fx.Uptime.Ms += 1000;
        fx.Supervisor.OnIdentityChanged();
        Expect(fx.Wire.Requests[0].Aborts == 1, "the pending flow did not abort its own watch");
        Expect(rfx.Wire.Requests[0].Aborts == 0,
            "the policy channel aborted the independent heartbeat's in-flight beat");
        Expect(fx.Transport.Attempts[1].RequestSeq == 3,
            "the new-identity watch did not take the next global requestSeq");

        // the heartbeat's next round does not abort the policy channel either: the beat completes,
        // the next beat draws the NEXT global seq and both channels keep their own in-flight state
        rfx.Wire.Requests[0].DeliverStream();
        rfx.Wire.Requests[0].Complete(Signed204(rfx.Transport.Attempts[0], rfx.Transport.Calls[0],
            TransportWallBase + 1000));
        FireReporterScheduler(rfx);
        Expect(rfx.Transport.Attempts[1].RequestSeq == 4,
            "the second heartbeat beat did not take the next global requestSeq: "
            + rfx.Transport.Attempts[1].RequestSeq);
        Expect(fx.Wire.Requests[0].Aborts == 1 && rfx.Wire.Requests[0].Aborts == 0,
            "the heartbeat channel aborted a policy-channel operation");
        // every attempt of the whole process drew a distinct, strictly increasing sequence:
        // watch 1, beat 2, watch 3 (the new-identity request), beat 4
        Expect(fx.Transport.Attempts.Count == 2 && rfx.Transport.Attempts.Count == 2,
            "the two channels did not draw exactly two attempts each");
        for (int i = 0; i < fx.Transport.Attempts.Count; i++)
        {
            Expect(fx.Transport.Attempts[i].RequestSeq == i * 2 + 1,
                "a policy attempt drew a non-global sequence: " + fx.Transport.Attempts[i].RequestSeq);
            Expect(rfx.Transport.Attempts[i].RequestSeq == i * 2 + 2,
                "a heartbeat attempt drew a non-global sequence: " + rfx.Transport.Attempts[i].RequestSeq);
        }
        Console.WriteLine("PASS Heartbeat_ProcessIdentitySharedAcrossChannels");
    }

    private static void Heartbeat_ConnectionPolicyRaisesServicePointCapacity()
    {
        // The .NET 3.5 default is TWO connections per host: with the long-polling Watch plus the
        // independent heartbeat (and the later audit upload), the transports would queue behind the
        // limit. The explicit per-origin policy lifts ONE ServicePoint and never lowers it.
        Uri origin = new Uri("http://127.0.0.1:8788");
        ServicePoint point = ServicePointManager.FindServicePoint(origin);
        RecordingLog policyLog = new RecordingLog();
        WatchV1ConnectionPolicy.RaiseCapacity("http://127.0.0.1:8788",
            WatchV1ConnectionPolicy.DefaultCapacity, policyLog);
        Expect(point.ConnectionLimit >= WatchV1ConnectionPolicy.DefaultCapacity,
            "the connection policy did not lift the ServicePoint capacity to "
            + WatchV1ConnectionPolicy.DefaultCapacity + ": " + point.ConnectionLimit);
        WatchV1ConnectionPolicy.RaiseCapacity("http://127.0.0.1:8788", 2, policyLog);
        Expect(point.ConnectionLimit >= WatchV1ConnectionPolicy.DefaultCapacity,
            "the connection policy lowered an existing higher limit");

        // a failure is NEVER silent (fix round 1 Minor): the alarm names the two-connection default
        WatchV1ConnectionPolicy.RaiseCapacity("not-a-url", WatchV1ConnectionPolicy.DefaultCapacity, policyLog);
        WatchV1ConnectionPolicy.RaiseCapacity(null, WatchV1ConnectionPolicy.DefaultCapacity, policyLog);
        Expect(policyLog.Alarms.Count >= 1,
            "a connection policy failure was not alarmed (the .NET 3.5 two-connection default would stay in effect silently)");

        // the supervisor's Start wires the same policy for its own origin (the raise itself is
        // logged only when it actually raises - an earlier fixture in the process may have done it)
        SupervisorFixture fx = NewSupervisorFixture();
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        ServicePoint supervisorPoint = ServicePointManager.FindServicePoint(new Uri("http://127.254.1.7:8788"));
        Expect(supervisorPoint.ConnectionLimit >= WatchV1ConnectionPolicy.DefaultCapacity,
            "the supervisor start did not raise the connection capacity for its own origin: "
            + supervisorPoint.ConnectionLimit);
        Console.WriteLine("PASS Heartbeat_ConnectionPolicyRaisesServicePointCapacity");
    }

    // ── Task 12 (spec 9.2): heartbeatV1Enabled 周期协商 ──────────────────────────

    /// <summary>
    /// The enabled heartbeat ack 200 body: the VersionBody field set plus the optional negotiated
    /// heartbeatIntervalMs (spec 9.2) - ONLY protocol metadata, never business policy.
    /// intervalMs &gt; 0 carries the value; intervalRawText carries an ILLEGAL typed value
    /// (a protocol error); both zero/null omits the field entirely.
    /// </summary>
    private static byte[] BuildHeartbeatAckBody(WatchV1Attempt attempt, WatchV1TransportCall call,
        string serverTimeUtc, long intervalMs, string intervalRawText)
    {
        StringBuilder b = new StringBuilder(360);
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
        b.Append(",\"remoteEndpointIp\":").Append(JsonText("127.0.0.1"));
        b.Append(",\"policyId\":").Append(JsonText("pol-ready-01"));
        b.Append(",\"effectiveRev\":").Append(41.ToString(CultureInfo.InvariantCulture));
        b.Append(",\"effectiveHash\":").Append(JsonText(ModelHashFor("pol-ready-01")));
        if (intervalRawText != null)
        {
            b.Append(",\"heartbeatIntervalMs\":").Append(intervalRawText);
        }
        else if (intervalMs > 0)
        {
            b.Append(",\"heartbeatIntervalMs\":").Append(intervalMs.ToString(CultureInfo.InvariantCulture));
        }
        b.Append(",\"serverTimeUtc\":").Append(JsonText(serverTimeUtc));
        b.Append('}');
        return Bytes(b.ToString());
    }

    /// <summary>A signed enabled heartbeat ack 200 (the current server tuple echoed as the ack tuple).</summary>
    private static ScriptedWebResponse HeartbeatAck200(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, long intervalMs)
    {
        return HeartbeatAck200Raw(attempt, call, serverTimeMs, intervalMs, null);
    }

    private static ScriptedWebResponse HeartbeatAck200Raw(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, long intervalMs, string intervalRawText)
    {
        byte[] body = BuildHeartbeatAckBody(attempt, call, Ts(serverTimeMs), intervalMs, intervalRawText);
        return BuildSignedResponse(attempt, call, 200, Ts(serverTimeMs),
            "pol-ready-01", 41, ModelHashFor("pol-ready-01"), "", 0,
            body, "application/json; charset=utf-8", false);
    }

    /// <summary>A full-snapshot 200 (the ChangedBody shape) carrying the optional negotiated
    /// heartbeatIntervalMs the enabled server appends to the Watch/rebind/full-policy 200.</summary>
    private static ScriptedWebResponse Signed200WithInterval(WatchV1Attempt attempt, WatchV1TransportCall call,
        long serverTimeMs, string policyId, long rev, long intervalMs)
    {
        string hash = ModelHashFor(policyId);
        byte[] changed = BuildChangedBody(attempt, call, Ts(serverTimeMs), policyId, rev, hash,
            BuildKvText(policyId, rev, hash), BuildFlatJson(policyId, rev, hash), "10.1.2.3");
        string json = Encoding.UTF8.GetString(changed);
        json = json.Substring(0, json.Length - 1) + ",\"heartbeatIntervalMs\":"
            + intervalMs.ToString(CultureInfo.InvariantCulture) + "}";
        return BuildSignedResponse(attempt, call, 200, Ts(serverTimeMs), policyId, rev, hash, "", 0,
            Bytes(json), "application/json; charset=utf-8", false);
    }

    private static bool LogContains(RecordingLog log, string needle)
    {
        lock (log.Infos)
        {
            for (int i = 0; i < log.Infos.Count; i++)
            {
                if (log.Infos[i].IndexOf(needle, StringComparison.Ordinal) >= 0) return true;
            }
        }
        return false;
    }

    private static void Heartbeat_MissingAfterNegotiationRetainsInterval()
    {
        ReporterFixture rfx = new ReporterFixture();
        SupervisorFixture fx = rfx.Fx;
        SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
        fx.Supervisor.Start();
        Expect(rfx.Reporter.Running, "the reporter did not start when the supervisor engaged");

        // 1. PRE-NEGOTIATION: an ack with an ILLEGAL interval type (a non-number) is a protocol
        //    error - the whole response is invalid, the reporter keeps the LEGACY base and backs
        //    off (spec 9.2: 非法类型保持 legacy 并记录协议错误).
        FireReporterScheduler(rfx);
        ScriptedRequest badBeat = rfx.Wire.Requests[0];
        badBeat.DeliverStream();
        string badBody = Encoding.UTF8.GetString(badBeat.WrittenBody);
        long legacyBase = WatchBodyNumber(badBody, "heartbeatIntervalMs");
        Expect(legacyBase >= WatchV1HeartbeatReporter.LegacyIntervalMinMs
            && legacyBase <= WatchV1HeartbeatReporter.LegacyIntervalMaxMs,
            "the pre-negotiation beat did not report the legacy base: " + legacyBase);
        badBeat.Complete(HeartbeatAck200Raw(rfx.Transport.Attempts[0], rfx.Transport.Calls[0],
            TransportWallBase + 1000, 0, "\"NaN\""));
        Expect(rfx.Reporter.ProtocolErrors == 1,
            "the illegal-typed interval ack was not recorded as a protocol error");
        Expect(LogContains(fx.Log, "watch heartbeat protocol error"),
            "the illegal-typed interval ack was not logged as a protocol error");
        Expect(!rfx.Reporter.IntervalNegotiated,
            "an illegal-typed interval value negotiated an interval");
        long afterBad = rfx.Reporter.ReportedIntervalMs;
        Expect(afterBad >= WatchV1HeartbeatReporter.LegacyIntervalMinMs
            && afterBad <= WatchV1HeartbeatReporter.LegacyIntervalMaxMs,
            "the illegal-typed interval ack left the legacy base: " + afterBad);
        long badBackoff = rfx.Scheduler.CurrentDelay;
        Expect(badBackoff >= 800 && badBackoff <= 1200,
            "the protocol-error backoff is not the first ladder step: " + badBackoff);

        // 2. The supervisor's Watch 200 carries the negotiated 60000 ms: the push adopts it
        //    (spec 9.2: 开关开启且值合法采用配置值), the base becomes 60000 ms.
        fx.Wire.Requests[0].Complete(Signed200WithInterval(AttemptOf(fx, 0), CallOf(fx, 0),
            TransportWallBase, "pol-ready-01", 41, 60000));
        Expect(fx.Supervisor.State == WatchV1SupervisorState.Watching, "the watch 200 did not converge ready");
        Expect(rfx.Reporter.IntervalNegotiated,
            "the Watch 200 carrying heartbeatIntervalMs did not negotiate the interval");
        Expect(rfx.Reporter.ReportedIntervalMs == 60000,
            "the negotiated base is not 60000 ms: " + rfx.Reporter.ReportedIntervalMs);

        // 3. The next beat reports the negotiated base; a MISSING field in the ack retains it
        //    (spec 9.2: 曾协商后字段缺失保留最后有效周期, 不回到 legacy).
        FireReporterScheduler(rfx);
        ScriptedRequest beat = rfx.Wire.Requests[1];
        beat.DeliverStream();
        string beatBody = Encoding.UTF8.GetString(beat.WrittenBody);
        Expect(WatchBodyText(beatBody, "identityState") == "ready",
            "the post-negotiation beat did not report the converged state");
        Expect(WatchBodyNumber(beatBody, "heartbeatIntervalMs") == 60000,
            "the beat did not report the negotiated 60000 ms base");
        beat.Complete(HeartbeatAck200(rfx.Transport.Attempts[1], rfx.Transport.Calls[1],
            TransportWallBase + 2000, 0));
        Expect(rfx.Reporter.ReportedIntervalMs == 60000,
            "a missing interval field after negotiation changed the base: " + rfx.Reporter.ReportedIntervalMs);
        long missingRound = rfx.Scheduler.CurrentDelay;
        Expect(missingRound >= 54000 && missingRound <= 66000,
            "the retained 60000 ms base did not arm the 54..66 s round: " + missingRound);

        // 4. Out-of-range values CLAMP to the protocol boundary and the signed configuration
        //    correction is recorded (spec 9.2: 数值越界钳到 15000/120000).
        FireReporterScheduler(rfx);
        ScriptedRequest highBeat = rfx.Wire.Requests[2];
        highBeat.DeliverStream();
        Expect(WatchBodyNumber(Encoding.UTF8.GetString(highBeat.WrittenBody), "heartbeatIntervalMs") == 60000,
            "the beat before the out-of-range ack did not report the negotiated base");
        highBeat.Complete(HeartbeatAck200(rfx.Transport.Attempts[2], rfx.Transport.Calls[2],
            TransportWallBase + 3000, 130000));
        Expect(rfx.Reporter.ReportedIntervalMs == 120000,
            "an above-range interval was not clamped to 120000 ms: " + rfx.Reporter.ReportedIntervalMs);
        Expect(LogContains(fx.Log, "clamped"),
            "the out-of-range interval clamp was not recorded as a signed configuration correction");
        long highRound = rfx.Scheduler.CurrentDelay;
        Expect(highRound >= 108000 && highRound <= 132000,
            "the clamped 120000 ms base did not arm the 108..132 s round: " + highRound);

        // 5. A later MISSING field retains the CLAMPED base (never back to legacy).
        FireReporterScheduler(rfx);
        ScriptedRequest retainedBeat = rfx.Wire.Requests[3];
        retainedBeat.DeliverStream();
        retainedBeat.Complete(HeartbeatAck200(rfx.Transport.Attempts[3], rfx.Transport.Calls[3],
            TransportWallBase + 4000, 0));
        Expect(rfx.Reporter.ReportedIntervalMs == 120000,
            "a missing field after the clamp did not retain the clamped base: " + rfx.Reporter.ReportedIntervalMs);
        long retainedRound = rfx.Scheduler.CurrentDelay;
        Expect(retainedRound >= 108000 && retainedRound <= 132000,
            "the retained clamped base did not stay in the 108..132 s round: " + retainedRound);

        // 6. A below-range value clamps to 15000 ms; a valid in-range value is adopted verbatim.
        FireReporterScheduler(rfx);
        ScriptedRequest lowBeat = rfx.Wire.Requests[4];
        lowBeat.DeliverStream();
        lowBeat.Complete(HeartbeatAck200(rfx.Transport.Attempts[4], rfx.Transport.Calls[4],
            TransportWallBase + 5000, 5000));
        Expect(rfx.Reporter.ReportedIntervalMs == 15000,
            "a below-range interval was not clamped to 15000 ms: " + rfx.Reporter.ReportedIntervalMs);
        FireReporterScheduler(rfx);
        ScriptedRequest exactBeat = rfx.Wire.Requests[5];
        exactBeat.DeliverStream();
        exactBeat.Complete(HeartbeatAck200(rfx.Transport.Attempts[5], rfx.Transport.Calls[5],
            TransportWallBase + 6000, 30000));
        Expect(rfx.Reporter.ReportedIntervalMs == 30000,
            "an in-range interval was not adopted verbatim: " + rfx.Reporter.ReportedIntervalMs);
        Expect(rfx.Reporter.ProtocolErrors == 1,
            "the negotiation rounds changed the protocol error count");

        // 7. An illegal-typed value AFTER negotiation keeps the LAST VALID base (not legacy).
        FireReporterScheduler(rfx);
        ScriptedRequest lateBadBeat = rfx.Wire.Requests[6];
        lateBadBeat.DeliverStream();
        lateBadBeat.Complete(HeartbeatAck200Raw(rfx.Transport.Attempts[6], rfx.Transport.Calls[6],
            TransportWallBase + 7000, 0, "\"NaN\""));
        Expect(rfx.Reporter.ProtocolErrors == 2,
            "the late illegal-typed ack was not recorded as a protocol error");
        Expect(rfx.Reporter.ReportedIntervalMs == 30000,
            "an illegal-typed value after negotiation did not keep the last valid base: "
            + rfx.Reporter.ReportedIntervalMs);
        Console.WriteLine("PASS Heartbeat_MissingAfterNegotiationRetainsInterval");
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
        ResetStyleSnapshotIo();   // every supervisor test is isolated from the real HKLM PolicyStyle value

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

    // --- Task 14: provisioning, mixed-version rollout and operations views (suite Rollout) ---

    /// <summary>Locates a repository source file from the running test assembly (walks up to the repo root).</summary>
    private static string RepoFile(string relativeName)
    {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            if (File.Exists(Path.Combine(dir, "version.txt"))
                && File.Exists(Path.Combine(dir, "WatermarkServer.cs")))
                return Path.Combine(dir, relativeName);
            DirectoryInfo parent = Directory.GetParent(dir);
            if (parent == null) break;
            dir = parent.FullName;
        }
        throw new Exception("repository root not found from " + AppDomain.CurrentDomain.BaseDirectory);
    }

    /// <summary>
    /// Task 14: the unsigned-404 old-server exit belongs to the FIRST migration with
    /// allowLegacyInitial ONLY. A fresh device without allowLegacy treats the same 404 as a
    /// bounded v1 failure, and an ESTABLISHED v1 device never downgrades on unsigned 404/401 -
    /// the trusted ready policy and the watch high-water are never lowered.
    /// </summary>
    private static void Rollout_Unsigned404OnlyFallsBackDuringInitialAllowLegacy()
    {
        // (a) FRESH device + allowLegacyInitial: the FIRST unsigned 404 enters Legacy; the
        // supervisor stops issuing v1 policy requests and never writes a v1 cache state.
        SupervisorFixture allowLegacy = new SupervisorFixture(true, false);
        SeedIdentity(allowLegacy, SupIdentity("user-a", 1, 100, 5));
        allowLegacy.Supervisor.Start();
        Expect(allowLegacy.Wire.Requests.Count == 1, "the fresh allowLegacy device did not start a v1 watch");
        allowLegacy.Wire.Requests[0].Complete(UnsignedError(AttemptOf(allowLegacy, 0), 404, "route_unavailable"));
        Expect(allowLegacy.Supervisor.State == WatchV1SupervisorState.Legacy,
            "the first unsigned 404 with allowLegacyInitial did not enter Legacy");
        int legacyRequests = allowLegacy.Wire.Requests.Count;
        allowLegacy.Uptime.Ms += 120000;
        FireScheduler(allowLegacy);
        allowLegacy.Supervisor.OnIdentityChanged();
        Expect(allowLegacy.Wire.Requests.Count == legacyRequests,
            "the Legacy supervisor kept issuing v1 policy requests");
        // The legacy entry NEVER fabricates a v1 tuple: the local cache may hold the
        // legal identity-pending SafeBaseline (OnIdentityChanged keeps fencing), but no
        // READY v1 tuple and no watch high-water ever appear.
        WatchV1CacheSnapshot legacyCache = VerifiedCache(allowLegacy);
        Expect(legacyCache == null
            || (legacyCache.State != WatchV1CacheState.Ready && legacyCache.HighWaterRev == 0),
            "the legacy entry fabricated a v1 ready tuple/high-water: "
            + (legacyCache == null ? "<null>" : legacyCache.State.ToString() + "/" + legacyCache.Source));
        allowLegacy.Supervisor.Stop();

        // (b) FRESH device WITHOUT allowLegacy (the production default): the same unsigned 404 is
        // a bounded v1 network failure - NEVER a legacy entry.
        SupervisorFixture noLegacy = NewSupervisorFixture();
        SeedIdentity(noLegacy, SupIdentity("user-a", 1, 100, 5));
        noLegacy.Supervisor.Start();
        Expect(noLegacy.Wire.Requests.Count == 1, "the fresh device did not start a v1 watch");
        noLegacy.Wire.Requests[0].Complete(UnsignedError(AttemptOf(noLegacy, 0), 404, "route_unavailable"));
        Expect(noLegacy.Supervisor.State != WatchV1SupervisorState.Legacy,
            "an unsigned 404 moved a non-allowLegacy device into Legacy");
        for (int i = 0; i < 3; i++)
        {
            FireScheduler(noLegacy);
            int index = noLegacy.Wire.Requests.Count - 1;
            Expect(noLegacy.Wire.Requests.Count > 0, "the bounded v1 chain stopped issuing attempts");
            noLegacy.Wire.Requests[index].Complete(UnsignedError(AttemptOf(noLegacy, index), 404, "route_unavailable"));
            Expect(noLegacy.Supervisor.State != WatchV1SupervisorState.Legacy,
                "repeated unsigned 404s downgraded a non-allowLegacy device into Legacy");
        }
        // A fresh device starts in the IdentityPending flow; repeated unsigned 404s keep the
        // bounded v1 chain (IdentityPending / VersionFallback) - NEVER a legacy entry.
        Expect(noLegacy.Supervisor.State == WatchV1SupervisorState.IdentityPending
            || noLegacy.Supervisor.State == WatchV1SupervisorState.VersionFallback,
            "the non-allowLegacy device left the bounded v1 chain: "
            + noLegacy.Supervisor.State.ToString() + " requests=" + noLegacy.Wire.Requests.Count.ToString());
        WatchV1CacheSnapshot noLegacyCache = VerifiedCache(noLegacy);
        Expect(noLegacyCache == null
            || (noLegacyCache.State != WatchV1CacheState.Ready && noLegacyCache.HighWaterRev == 0),
            "the unsigned failures fabricated a v1 ready tuple/high-water");
        noLegacy.Supervisor.Stop();

        // (c) ESTABLISHED v1 trust: unsigned 404 AND unsigned 401 never downgrade; the trusted
        // ready policy and the watch high-water survive (rev/high-water 不回降).
        SupervisorFixture established = new SupervisorFixture(true, false);
        SeedIdentity(established, SupIdentity("user-a", 1, 100, 5));
        established.Supervisor.Start();
        established.Wire.Requests[0].Complete(Signed200(AttemptOf(established, 0),
            CallOf(established, 0), TransportWallBase, "pol-ready-01", 41));
        Expect(established.Supervisor.State == WatchV1SupervisorState.Watching,
            "the seed 200 did not reach Watching");
        WatchV1CacheSnapshot ready = VerifiedCache(established);
        Expect(ready.State == WatchV1CacheState.Ready && ready.HighWaterRev == 41,
            "the seed 200 did not establish the watch high-water");
        for (int i = 0; i < 3; i++)
        {
            FireScheduler(established);
            int index = established.Wire.Requests.Count - 1;
            established.Wire.Requests[index].Complete(UnsignedError(AttemptOf(established, index), 404, "route_unavailable"));
            Expect(established.Supervisor.State != WatchV1SupervisorState.Legacy,
                "an unsigned 404 downgraded an ESTABLISHED v1 device into Legacy");
        }
        for (int i = 0; i < 2; i++)
        {
            FireScheduler(established);
            int index = established.Wire.Requests.Count - 1;
            established.Wire.Requests[index].Complete(UnsignedError(AttemptOf(established, index), 401, "unknown_key"));
            Expect(established.Supervisor.State != WatchV1SupervisorState.Legacy,
                "an unsigned 401 downgraded an ESTABLISHED v1 device into Legacy");
        }
        WatchV1CacheSnapshot afterFailures = VerifiedCache(established);
        Expect(afterFailures.State == WatchV1CacheState.Ready
            && afterFailures.HighWaterRev == 41
            && string.Equals(afterFailures.PolicyId, "pol-ready-01", StringComparison.Ordinal),
            "the unsigned failures lowered the trusted rev/high-water");
        established.Supervisor.Stop();
        Console.WriteLine("PASS Rollout_Unsigned404OnlyFallsBackDuringInitialAllowLegacy");
    }

    private sealed class EndpointNullSurfaceFactory : IFrameSurfaceFactory
    {
        public Bitmap Create(int width, int height, PixelFormat format) { return new Bitmap(1, 1, format); }
    }

    private sealed class EndpointNullPresenter : ILayeredFramePresenter
    {
        public bool Present(Bitmap frame, Rectangle virtualBounds, out int win32Error)
        {
            win32Error = 0;
            return true;
        }
    }

    private static WatermarkForm NewEndpointForm()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 800));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { key }), 1L);
        return WatermarkForm.CreateRenderingTestInstance(topology,
            new EndpointNullSurfaceFactory(), new EndpointNullPresenter());
    }

    private static object EndpointField(object target, string name)
    {
        Type type = target as Type;
        object instance = type == null ? target : null;
        if (type == null) type = target.GetType();
        FieldInfo field = type.GetField(name, BindingFlags.Instance | BindingFlags.Static |
            BindingFlags.Public | BindingFlags.NonPublic);
        if (field == null) throw new MissingFieldException(type.FullName + "." + name);
        return field.GetValue(instance);
    }

    private static void SetEndpointField(object target, string name, object value)
    {
        Type type = target as Type;
        object instance = type == null ? target : null;
        if (type == null) type = target.GetType();
        FieldInfo field = type.GetField(name, BindingFlags.Instance | BindingFlags.Static |
            BindingFlags.Public | BindingFlags.NonPublic);
        if (field == null) throw new MissingFieldException(type.FullName + "." + name);
        field.SetValue(instance, value);
    }

    private static void EndpointInvoke(object target, string name, params object[] args)
    {
        MethodInfo method = target.GetType().GetMethod(name, BindingFlags.Instance |
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (method == null) throw new MissingMethodException(target.GetType().FullName + "." + name);
        method.Invoke(target, args);
    }

    private static string EndpointTempDir(string name)
    {
        string dir = Path.Combine(Path.GetTempPath(), "ng-endpoint-" + name + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void Endpoint_StrictValidationAndSafeBaseline()
    {
        Expect(WatchV1SafeBaseline.KvText.IndexOf("server_endpoint=\n", StringComparison.Ordinal) >= 0,
            "the SafeBaseline lacks the empty server_endpoint reset");
        Type helper = Type.GetType("ServerEndpointOverride");
        Expect(helper != null, "the shared ServerEndpointOverride helper is missing");
        MethodInfo parse = helper.GetMethod("TryParse", BindingFlags.Public | BindingFlags.Static);
        string[] valid = new string[] { "172.16.91.33:1", "server.example.com:65535", "a-b.c:8888" };
        for (int i = 0; i < valid.Length; i++)
        {
            object[] args = new object[] { valid[i], BakedConfig.ServerPort, null, 0 };
            Expect((bool)parse.Invoke(null, args) && (string)args[2] == valid[i].Substring(0, valid[i].LastIndexOf(':')),
                "a valid endpoint was rejected: " + valid[i]);
            Expect((int)args[3] == int.Parse(valid[i].Substring(valid[i].LastIndexOf(':') + 1), CultureInfo.InvariantCulture),
                "a valid endpoint port was not parsed: " + valid[i]);
        }
        object[] bareArgs = new object[] { "172.16.91.34", 43210, null, 0 };
        Expect((bool)parse.Invoke(null, bareArgs) && (string)bareArgs[2] == "172.16.91.34" &&
            (int)bareArgs[3] == 43210,
            "a bare host did not resolve against the supplied baked/default port");
        string[] invalid = new string[] { "", null, "http://host:8888", "host:8888/path", " host:8888",
            "host:8888 ", "host:0", "host:65536", "host:-1", "host:+8", "[::1]:8888",
            "host_name:8888", ":8888", "host:port", "host:8888:1" };
        for (int i = 0; i < invalid.Length; i++)
        {
            object[] args = new object[] { invalid[i], BakedConfig.ServerPort, null, 0 };
            Expect(!(bool)parse.Invoke(null, args), "an invalid endpoint was accepted: " + invalid[i]);
        }
        Console.WriteLine("PASS Endpoint_StrictValidationAndSafeBaseline");
    }

    private static void Endpoint_ApplySwitchPersistsAndEmptyDoesNotSwitch()
    {
        string dir = EndpointTempDir("apply");
        WatermarkForm form = NewEndpointForm();
        try
        {
            string path = Path.Combine(Path.Combine(dir, "nested"), "server_endpoint.txt");
            SetEndpointField(form, "ServerEndpointFilePathOverride", path);
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] {
                new string[] { "server_endpoint=172.16.91.33:9999" } });
            Expect((string)EndpointField(form, "_serverIp") == "172.16.91.33" &&
                (int)EndpointField(form, "_serverPort") == 9999,
                "KV apply did not switch the current endpoint");
            Expect(File.ReadAllText(path, Encoding.ASCII) == "172.16.91.33:9999",
                "KV apply did not persist the ASCII endpoint override");
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] {
                new string[] { "server_endpoint=172.16.91.34" } });
            Expect((string)EndpointField(form, "_serverIp") == "172.16.91.34" &&
                (int)EndpointField(form, "_serverPort") == BakedConfig.ServerPort,
                "a bare host did not keep the client's baked port");
            Expect(File.ReadAllText(path, Encoding.ASCII) ==
                "172.16.91.34:" + BakedConfig.ServerPort.ToString(CultureInfo.InvariantCulture),
                "a bare-host apply did not persist the resolved explicit host:baked-port");
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] { new string[] { "server_endpoint=" } });
            Expect((string)EndpointField(form, "_serverIp") == "172.16.91.34" &&
                (int)EndpointField(form, "_serverPort") == BakedConfig.ServerPort,
                "an empty KV value changed the current endpoint");
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] {
                new string[] { "server_endpoint=http://bad:1" } });
            Expect((string)EndpointField(form, "_serverIp") == "172.16.91.34",
                "an invalid KV value changed the current endpoint");
            EndpointInvoke(form, "ParseServerConfigResponse", new object[] {
                "{\"serverEndpoint\":\"server.example.com:8888\"}" });
            Expect((string)EndpointField(form, "_serverIp") == "server.example.com" &&
                (int)EndpointField(form, "_serverPort") == 8888,
                "JSON apply did not switch the current endpoint");
            Expect(File.ReadAllText(path, Encoding.ASCII) == "server.example.com:8888",
                "JSON apply did not persist the endpoint override");
            EndpointInvoke(form, "ParseServerConfigResponse", new object[] { "{\"serverEndpoint\":\"\"}" });
            Expect((string)EndpointField(form, "_serverIp") == "server.example.com",
                "an empty JSON value changed the current endpoint");
        }
        finally
        {
            form.Dispose();
            try { Directory.Delete(dir, true); } catch { }
        }
        Console.WriteLine("PASS Endpoint_ApplySwitchPersistsAndEmptyDoesNotSwitch");
    }

    private static void Endpoint_StartupOverrideAndInvalidFileFallsBack()
    {
        string dir = EndpointTempDir("startup");
        WatermarkForm form = NewEndpointForm();
        try
        {
            string path = Path.Combine(dir, "server_endpoint.txt");
            SetEndpointField(form, "ServerEndpointFilePathOverride", path);
            File.WriteAllText(path, "172.16.91.33:9999", Encoding.ASCII);
            EndpointInvoke(form, "ApplyBakedConfig");
            Expect((string)EndpointField(form, "_serverIp") == "172.16.91.33" &&
                (int)EndpointField(form, "_serverPort") == 9999,
                "a valid startup override did not win over the baked endpoint");
            Expect((bool)EndpointField(form, "_serverEndpointOverrideActive"),
                "the startup endpoint was not marked as override-active");
            File.WriteAllText(path, "http://invalid:9999", Encoding.ASCII);
            EndpointInvoke(form, "ApplyBakedConfig");
            Expect((string)EndpointField(form, "_serverIp") == BakedConfig.ServerIp &&
                (int)EndpointField(form, "_serverPort") == BakedConfig.ServerPort,
                "an invalid startup override did not fall back to the baked endpoint");
            Expect(!(bool)EndpointField(form, "_serverEndpointOverrideActive"),
                "an invalid startup override remained marked active");
        }
        finally
        {
            form.Dispose();
            try { Directory.Delete(dir, true); } catch { }
        }
        Console.WriteLine("PASS Endpoint_StartupOverrideAndInvalidFileFallsBack");
    }

    private static void Endpoint_HeartbeatFailureRevertsAndResetsBackoff()
    {
        string dir = EndpointTempDir("failure");
        WatermarkForm form = NewEndpointForm();
        try
        {
            string path = Path.Combine(dir, "server_endpoint.txt");
            SetEndpointField(form, "ServerEndpointFilePathOverride", path);
            EndpointInvoke(form, "ApplyBakedConfig");
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] {
                new string[] { "server_endpoint=172.16.91.33:9999" } });
            SetEndpointField(form, "_hbBackoffSec", 20);
            SetEndpointField(form, "_hbNextTry", DateTime.MinValue);
            form.HeartbeatPostOverride = delegate(string json) { return null; };
            Expect(!form.RunHeartbeatRound(), "a failed override heartbeat unexpectedly succeeded");
            Expect((string)EndpointField(form, "_serverIp") == BakedConfig.ServerIp &&
                (int)EndpointField(form, "_serverPort") == BakedConfig.ServerPort,
                "an override heartbeat failure did not revert to the baked endpoint");
            Expect(!File.Exists(path), "an override heartbeat failure did not clear the override file");
            Expect((int)EndpointField(form, "_hbBackoffSec") == 0 &&
                (DateTime)EndpointField(form, "_hbNextTry") == DateTime.MinValue,
                "an override heartbeat failure did not reset the heartbeat backoff");
            Expect(!(bool)EndpointField(form, "_serverEndpointOverrideActive"),
                "the reverted baked endpoint remained override-active");

            form.HeartbeatPostOverride = delegate(string json) { return null; };
            Expect(!form.RunHeartbeatRound(), "a failed baked heartbeat unexpectedly succeeded");
            Expect((int)EndpointField(form, "_hbBackoffSec") == 5,
                "a baked heartbeat failure lost the normal five-second backoff");
            Expect((DateTime)EndpointField(form, "_hbNextTry") > DateTime.Now,
                "a baked heartbeat failure did not arm the normal retry time");
        }
        finally
        {
            form.Dispose();
            try { Directory.Delete(dir, true); } catch { }
        }
        Console.WriteLine("PASS Endpoint_HeartbeatFailureRevertsAndResetsBackoff");
    }

    private static void Endpoint_WatchPolicyDeliveryMigratesService()
    {
        string dir = EndpointTempDir("watch-service");
        string path = Path.Combine(dir, "server_endpoint.txt");
        SupervisorFixture fx = NewSupervisorFixture();
        try
        {
            ServiceServerEndpoint.ResetForTests(path);
            fx.Supervisor.UrlBaseOverride = new Func<string>(ServiceServerEndpoint.CurrentUrlBase);
            SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
            fx.Supervisor.Start();
            fx.Wire.Requests[0].Complete(Signed200WithEndpoint(AttemptOf(fx, 0), CallOf(fx, 0),
                TransportWallBase, "pol-endpoint-01", 41, "172.16.91.33"));
            Expect(fx.Wire.Requests.Count == 2, "the Watch policy 200 did not begin the next round");
            Expect(CallOf(fx, 1).UrlBase == "http://172.16.91.33:" + BakedConfig.ServerPort,
                "the verified Watch bare host did not keep the Service baked port: " + CallOf(fx, 1).UrlBase);
            Expect(File.ReadAllText(path, Encoding.ASCII) ==
                "172.16.91.33:" + BakedConfig.ServerPort.ToString(CultureInfo.InvariantCulture),
                "the Watch bare-host migration did not persist the resolved explicit override");

            fx.Wire.Requests[1].Fail(new WebException("new server unavailable"));
            FireScheduler(fx);
            Expect(fx.Wire.Requests.Count == 3, "the failed Watch endpoint did not schedule an immediate baked retry");
            Expect(CallOf(fx, 2).UrlBase == "http://" + BakedConfig.ServerIp + ":" + BakedConfig.ServerPort,
                "the failed Watch endpoint did not revert to the baked URL");
            Expect(!File.Exists(path), "the failed Watch endpoint did not clear its override file");
            fx.Supervisor.Stop();
        }
        finally
        {
            try { fx.Supervisor.Stop(); } catch { }
            ServiceServerEndpoint.DisableForTests();
            try { Directory.Delete(dir, true); } catch { }
        }
        Console.WriteLine("PASS Endpoint_WatchPolicyDeliveryMigratesService");
    }

    private static void Endpoint_NonDefaultBakedPortDrivesOverlayAndWatch()
    {
        string dir = EndpointTempDir("nondefault-baked-port");
        string overlayPath = Path.Combine(dir, "overlay_endpoint.txt");
        string watchPath = Path.Combine(dir, "watch_endpoint.txt");
        WatermarkForm form = NewEndpointForm();
        SupervisorFixture fx = NewSupervisorFixture();
        try
        {
            ServerEndpointOverride.TestBakedDefaultPortOverride = 43210;
            SetEndpointField(form, "ServerEndpointFilePathOverride", overlayPath);
            EndpointInvoke(form, "ApplyBakedConfig");
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] {
                new string[] { "server_endpoint=172.16.91.35" } });
            Expect((string)EndpointField(form, "_serverIp") == "172.16.91.35" &&
                (int)EndpointField(form, "_serverPort") == 43210,
                "the production Overlay bare-host apply did not use the non-default baked port");
            Expect(File.ReadAllText(overlayPath, Encoding.ASCII) == "172.16.91.35:43210",
                "the Overlay bare-host apply did not persist host:43210");
            EndpointInvoke(form, "ApplyPolicyKeyValueLines", new object[] {
                new string[] { "server_endpoint=172.16.91.35:7777" } });
            Expect((int)EndpointField(form, "_serverPort") == 7777 &&
                File.ReadAllText(overlayPath, Encoding.ASCII) == "172.16.91.35:7777",
                "an explicit host:port did not override the non-default baked-port seam");

            ServiceServerEndpoint.ResetForTests(watchPath);
            fx.Supervisor.UrlBaseOverride = new Func<string>(ServiceServerEndpoint.CurrentUrlBase);
            SeedIdentity(fx, SupIdentity("user-a", 1, 100, 5));
            fx.Supervisor.Start();
            fx.Wire.Requests[0].Complete(Signed200WithEndpoint(AttemptOf(fx, 0), CallOf(fx, 0),
                TransportWallBase, "pol-bare-port", 41, "172.16.91.35"));
            Expect(CallOf(fx, 1).UrlBase == "http://172.16.91.35:43210",
                "the production Watch bare-host apply did not use host:43210: " + CallOf(fx, 1).UrlBase);
            Expect(File.ReadAllText(watchPath, Encoding.ASCII) == "172.16.91.35:43210",
                "the Watch bare-host apply did not persist host:43210");
            fx.Wire.Requests[1].Complete(Signed200WithEndpoint(AttemptOf(fx, 1), CallOf(fx, 1),
                TransportWallBase + 1000, "pol-explicit-port", 42, "172.16.91.35:7777"));
            Expect(CallOf(fx, 2).UrlBase == "http://172.16.91.35:7777" &&
                File.ReadAllText(watchPath, Encoding.ASCII) == "172.16.91.35:7777",
                "the Watch explicit host:port did not override the non-default baked-port seam");
            fx.Supervisor.Stop();
        }
        finally
        {
            try { fx.Supervisor.Stop(); } catch { }
            form.Dispose();
            ServiceServerEndpoint.DisableForTests();
            ServerEndpointOverride.TestBakedDefaultPortOverride = 0;
            try { Directory.Delete(dir, true); } catch { }
        }
        Console.WriteLine("PASS Endpoint_NonDefaultBakedPortDrivesOverlayAndWatch");
    }

    private static void Endpoint_HeartbeatReporterOnlyTransportFailureReverts()
    {
        string dir = EndpointTempDir("heartbeat-transport-classification");
        string path = Path.Combine(dir, "server_endpoint.txt");
        ReporterFixture rfx = new ReporterFixture();
        try
        {
            ServiceServerEndpoint.ResetForTests(path);
            Expect(ServiceServerEndpoint.ApplyPolicyKv("server_endpoint=172.16.91.33:9999\n"),
                "the heartbeat fixture could not activate its migrated endpoint");
            rfx.Reporter.UrlBaseOverride = new Func<string>(ServiceServerEndpoint.CurrentUrlBase);
            SeedIdentity(rfx.Fx, SupIdentity("user-a", 1, 100, 5));
            rfx.Fx.Supervisor.Start();

            FireReporterScheduler(rfx);
            Expect(rfx.Wire.Requests.Count == 1 &&
                rfx.Wire.Requests[0].Url.IndexOf("172.16.91.33:9999", StringComparison.Ordinal) >= 0,
                "the reporter did not use the migrated endpoint");
            rfx.Wire.Requests[0].DeliverStream();
            rfx.Wire.Requests[0].Complete(SignedError(rfx.Transport.Attempts[0], rfx.Transport.Calls[0],
                500, "maintenance", TransportWallBase + 1000, 0));
            Expect(File.Exists(path) && ServiceServerEndpoint.CurrentUrlBase() == "http://172.16.91.33:9999",
                "a signed error response cleared a valid heartbeat migration");

            FireReporterScheduler(rfx);
            Expect(rfx.Wire.Requests.Count == 2, "the signed-error backoff did not arm the next heartbeat");
            rfx.Wire.Requests[1].DeliverStream();
            rfx.Wire.Requests[1].Complete(UnsignedError(rfx.Transport.Attempts[1], 500, "maintenance"));
            Expect(File.Exists(path) && ServiceServerEndpoint.CurrentUrlBase() == "http://172.16.91.33:9999",
                "an unsigned response cleared a valid heartbeat migration");

            FireReporterScheduler(rfx);
            Expect(rfx.Wire.Requests.Count == 3, "the unsigned-response backoff did not arm the next heartbeat");
            rfx.Wire.Requests[2].DeliverStream();
            rfx.Wire.Requests[2].Fail(new WebException("genuine connection failure"));
            Expect(!File.Exists(path) && ServiceServerEndpoint.CurrentUrlBase() ==
                "http://" + BakedConfig.ServerIp + ":" + BakedConfig.ServerPort,
                "a genuine heartbeat transport failure did not revert to baked");
            FireReporterScheduler(rfx);
            Expect(rfx.Wire.Requests.Count == 4 &&
                rfx.Wire.Requests[3].Url.IndexOf(BakedConfig.ServerIp + ":" + BakedConfig.ServerPort,
                    StringComparison.Ordinal) >= 0,
                "the genuine-failure retry did not immediately use the baked endpoint");
            rfx.Reporter.Stop();
            rfx.Fx.Supervisor.Stop();
        }
        finally
        {
            try { rfx.Reporter.Stop(); } catch { }
            try { rfx.Fx.Supervisor.Stop(); } catch { }
            ServiceServerEndpoint.DisableForTests();
            try { Directory.Delete(dir, true); } catch { }
        }
        Console.WriteLine("PASS Endpoint_HeartbeatReporterOnlyTransportFailureReverts");
    }

    /// <summary>
    /// A fake credential subkey: the values the production registry reader would return.
    /// </summary>
    private sealed class FakeSubkeyReader : IWatchV1CredentialSubkeyReader
    {
        internal bool SubkeyExists = true;
        internal Dictionary<string, string> Values = new Dictionary<string, string>(StringComparer.Ordinal);

        public bool TryReadValue(string valueName, out string text)
        {
            text = null;
            if (!SubkeyExists) return false;
            return Values.TryGetValue(valueName, out text);
        }
    }

    /// <summary>
    /// Task 14: the provisioned device credentials live ONLY in the dedicated
    /// HKLM\SOFTWARE\NetGuard\WatchV1Credentials subkey under the EXACT value names; a missing
    /// subkey, a missing value or a partial triple is NeedsProvisioning (TryRead null); the
    /// secret is at least 256 bits; the provider never writes, and the root key's WatchV1Identity
    /// record stays a different, non-credential value.
    /// </summary>
    private static void Provisioning_CredentialsStayInHardenedSubkeyNotRootKey()
    {
        // The exact contract.
        Expect(WatchV1CredentialProvider.CredentialSubKeyName == "WatchV1Credentials",
            "the credential subkey name changed");
        Expect(WatchV1CredentialProvider.DeviceIdValueName == "WatchDeviceId",
            "the device id value name changed");
        Expect(WatchV1CredentialProvider.KeyIdValueName == "WatchKeyId",
            "the key id value name changed");
        Expect(WatchV1CredentialProvider.DeviceSecretValueName == "WatchDeviceSecret",
            "the device secret value name changed");
        Expect(WatchV1CredentialProvider.MinSecretBytes == 32,
            "the minimum device secret is no longer 256 bits");

        byte[] secret = Secret();
        string secretHex = Hex(secret);
        Expect(secret.Length >= 32, "the fixture secret is under 256 bits");

        // (a) A missing SUBKEY is NeedsProvisioning.
        FakeSubkeyReader missing = new FakeSubkeyReader();
        missing.SubkeyExists = false;
        Expect(new WatchV1CredentialProvider(missing).TryRead() == null,
            "a missing credential subkey provisioned a credential");

        // (b) Missing / partial / empty values fail closed to null (NEVER a weaker usable secret).
        FakeSubkeyReader empty = new FakeSubkeyReader();
        Expect(new WatchV1CredentialProvider(empty).TryRead() == null,
            "an empty subkey provisioned a credential");
        FakeSubkeyReader deviceIdOnly = new FakeSubkeyReader();
        deviceIdOnly.Values[WatchV1CredentialProvider.DeviceIdValueName] = "PC-001";
        Expect(new WatchV1CredentialProvider(deviceIdOnly).TryRead() == null,
            "a deviceId-only subkey provisioned a credential");
        FakeSubkeyReader deviceAndKey = new FakeSubkeyReader();
        deviceAndKey.Values[WatchV1CredentialProvider.DeviceIdValueName] = "PC-001";
        deviceAndKey.Values[WatchV1CredentialProvider.KeyIdValueName] = "key-001";
        Expect(new WatchV1CredentialProvider(deviceAndKey).TryRead() == null,
            "a subkey without the secret provisioned a credential");
        FakeSubkeyReader emptySecret = new FakeSubkeyReader();
        emptySecret.Values[WatchV1CredentialProvider.DeviceIdValueName] = "PC-001";
        emptySecret.Values[WatchV1CredentialProvider.KeyIdValueName] = "key-001";
        emptySecret.Values[WatchV1CredentialProvider.DeviceSecretValueName] = "";
        Expect(new WatchV1CredentialProvider(emptySecret).TryRead() == null,
            "an empty secret provisioned a credential");

        // (c) A malformed hex or an under-256-bit secret reads as MISSING (fail closed).
        FakeSubkeyReader badHex = new FakeSubkeyReader();
        badHex.Values[WatchV1CredentialProvider.DeviceIdValueName] = "PC-001";
        badHex.Values[WatchV1CredentialProvider.KeyIdValueName] = "key-001";
        badHex.Values[WatchV1CredentialProvider.DeviceSecretValueName] = "zz" + secretHex.Substring(2);
        Expect(new WatchV1CredentialProvider(badHex).TryRead() == null,
            "a malformed hex secret provisioned a credential");
        FakeSubkeyReader shortSecret = new FakeSubkeyReader();
        shortSecret.Values[WatchV1CredentialProvider.DeviceIdValueName] = "PC-001";
        shortSecret.Values[WatchV1CredentialProvider.KeyIdValueName] = "key-001";
        shortSecret.Values[WatchV1CredentialProvider.DeviceSecretValueName] = secretHex.Substring(0, 32);
        Expect(new WatchV1CredentialProvider(shortSecret).TryRead() == null,
            "a 128-bit secret provisioned a credential");

        // (d) The valid triple: the credential carries the trimmed ids and the exact secret.
        FakeSubkeyReader valid = new FakeSubkeyReader();
        valid.Values[WatchV1CredentialProvider.DeviceIdValueName] = "  PC-001  ";
        valid.Values[WatchV1CredentialProvider.KeyIdValueName] = " key-001 ";
        valid.Values[WatchV1CredentialProvider.DeviceSecretValueName] = " " + secretHex + " ";
        WatchV1Credential credential = new WatchV1CredentialProvider(valid).TryRead();
        Expect(credential != null, "the valid triple did not provision a credential");
        Expect(credential.DeviceId == "PC-001" && credential.KeyId == "key-001",
            "the provisioned ids were not trimmed");
        Expect(credential.Secret.Length == secret.Length, "the provisioned secret length changed");
        for (int i = 0; i < secret.Length; i++)
            Expect(credential.Secret[i] == secret[i], "the provisioned secret bytes changed at " + i);

        // (e) Root-key isolation: the root key's identity record stays a DIFFERENT value name and
        // the provider's read path opens ONLY the dedicated subkey (read-only, never a write).
        Expect(WatchV1RegistryIdentityStore.ValueName == "WatchV1Identity",
            "the root-key identity record is not the WatchV1Identity value");
        Expect(WatchV1RegistryIdentityStore.ValueName != WatchV1CredentialProvider.DeviceIdValueName
            && WatchV1RegistryIdentityStore.ValueName != WatchV1CredentialProvider.KeyIdValueName
            && WatchV1RegistryIdentityStore.ValueName != WatchV1CredentialProvider.DeviceSecretValueName,
            "the root-key identity record collides with a credential value name");

        // (f) Source locks: the provider opens the subkey READ-ONLY and the registry reader never
        // creates or writes keys; the installer hardens ONLY the subkey (never the NetGuard root).
        string source = File.ReadAllText(RepoFile("WatermarkService.WatchV1.cs"), Encoding.UTF8);
        Expect(source.IndexOf("Registry.LocalMachine.OpenSubKey(", StringComparison.Ordinal) >= 0
            && source.IndexOf("NgStorage.RegistryKeyPath + \"\\\\\" + WatchV1CredentialProvider.CredentialSubKeyName", StringComparison.Ordinal) >= 0,
            "the credential provider no longer opens the dedicated subkey");
        int providerAt = source.IndexOf("public sealed class WatchV1CredentialProvider", StringComparison.Ordinal);
        Expect(providerAt >= 0, "the credential provider was not found in the shared source");
        int providerEnd = source.IndexOf("public sealed class WatchV1RegistryTimeStore", StringComparison.Ordinal);
        Expect(providerEnd > providerAt, "the credential provider region could not be bounded");
        string providerSource = source.Substring(providerAt, providerEnd - providerAt);
        Expect(providerSource.IndexOf("CreateSubKey", StringComparison.Ordinal) < 0,
            "the credential provider creates registry keys");
        Expect(providerSource.IndexOf("SetValue", StringComparison.Ordinal) < 0,
            "the credential provider writes registry values");

        string install = File.ReadAllText(RepoFile("templates\\install.cmd"), Encoding.UTF8);
        Expect(install.IndexOf("SOFTWARE\\NetGuard\\WatchV1Credentials", StringComparison.Ordinal) >= 0,
            "the installer does not harden the WatchV1Credentials subkey");
        Expect(install.IndexOf("[1 17]", StringComparison.Ordinal) >= 0,
            "the installer does not restrict the subkey ACL to Administrators+SYSTEM");
        Expect(install.ToLowerInvariant().IndexOf("regini", StringComparison.Ordinal) >= 0,
            "the installer does not apply the subkey ACL through regini");
        // The regini SCRIPT CONTENT hardens ONLY the subkey (never the NetGuard root: normal
        // users must keep reading PolicyCache); the regini INVOCATION line only feeds the temp
        // script file and carries no key name.
        string[] lines = install.Split('\n');
        int reginiScriptAt = -1;
        int firstSecretWriteAt = -1;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r').Trim();
            if (reginiScriptAt < 0 && line.ToLowerInvariant().IndexOf("regini", StringComparison.Ordinal) >= 0
                && line.IndexOf("WATCH_REGINI", StringComparison.Ordinal) >= 0)
                reginiScriptAt = i;
            if (firstSecretWriteAt < 0 && line.IndexOf("reg add", StringComparison.OrdinalIgnoreCase) >= 0
                && line.IndexOf("WatchV1Credentials", StringComparison.Ordinal) >= 0
                && (line.IndexOf("WatchDeviceId", StringComparison.Ordinal) >= 0
                    || line.IndexOf("WatchKeyId", StringComparison.Ordinal) >= 0
                    || line.IndexOf("WatchDeviceSecret", StringComparison.Ordinal) >= 0))
                firstSecretWriteAt = i;
        }
        // Task 14 fix round 1 (I2): the subkey ACL is hardened BEFORE any secret value exists -
        // no window where a normal user could read the provisioned secret.
        Expect(reginiScriptAt >= 0, "install.cmd does not run regini for the subkey ACL hardening");
        Expect(firstSecretWriteAt >= 0, "install.cmd does not write the provisioned secret values");
        Expect(reginiScriptAt >= 0 && firstSecretWriteAt >= 0 && reginiScriptAt < firstSecretWriteAt,
            "install.cmd writes the secret before the subkey ACL is hardened (a normal user could read it)");
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r').Trim();
            if (line.ToLowerInvariant().IndexOf("regini", StringComparison.Ordinal) < 0) continue;
            if (line.StartsWith("rem", StringComparison.OrdinalIgnoreCase)) continue;   // comment lines
            if (line.StartsWith("echo", StringComparison.OrdinalIgnoreCase)) continue;  // message text lines
            if (line.IndexOf("WATCH_REGINI", StringComparison.Ordinal) >= 0) continue;   // the invocation
            Expect(line.IndexOf("WatchV1Credentials", StringComparison.Ordinal) >= 0,
                "the installer hardened a registry key other than the WatchV1Credentials subkey: " + line);
        }
        Console.WriteLine("PASS Provisioning_CredentialsStayInHardenedSubkeyNotRootKey");
    }
}
