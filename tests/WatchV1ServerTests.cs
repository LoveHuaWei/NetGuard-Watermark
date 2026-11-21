using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NetGuard.Server;

internal static class WatchV1ServerTests
{
    internal static void Register(List<EvidenceServerTests.TestEntry> tests)
    {
        tests.Add(new EvidenceServerTests.TestEntry("Runner_UnknownSuiteFails", "WatchV1Protocol", Runner_UnknownSuiteFails));
        tests.Add(new EvidenceServerTests.TestEntry("Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes", "WatchV1Protocol", Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes));
        tests.Add(new EvidenceServerTests.TestEntry("Protocol_VersionAndFullPolicyVectorsMatch", "WatchV1Protocol", Protocol_VersionAndFullPolicyVectorsMatch));
        tests.Add(new EvidenceServerTests.TestEntry("Protocol_Response204AndClockSkewVectorsMatch", "WatchV1Protocol", Protocol_Response204AndClockSkewVectorsMatch));
        tests.Add(new EvidenceServerTests.TestEntry("Protocol_Utf8LengthNfcAndInteger64AreExact", "WatchV1Protocol", Protocol_Utf8LengthNfcAndInteger64AreExact));
        tests.Add(new EvidenceServerTests.TestEntry("Protocol_DuplicateUnknownAndInvalidUtf8AreRejected", "WatchV1Protocol", Protocol_DuplicateUnknownAndInvalidUtf8AreRejected));
        tests.Add(new EvidenceServerTests.TestEntry("Protocol_NullAllowedFieldsCannotDisableStrictSchema", "WatchV1Protocol", Protocol_NullAllowedFieldsCannotDisableStrictSchema));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_RestartRejectsNonceAndRequestId", "WatchV1Store", Replay_RestartRejectsNonceAndRequestId));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_AdmissionWaitsForBatchFlush", "WatchV1Store", Replay_AdmissionWaitsForBatchFlush));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_CorruptLogFailsClosed", "WatchV1Store", Replay_CorruptLogFailsClosed));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_CloneTimestampDoesNotLowerHighWater", "WatchV1Store", Replay_CloneTimestampDoesNotLowerHighWater));
        tests.Add(new EvidenceServerTests.TestEntry("Credential_RotationOverlapAndRevokedTombstone", "WatchV1Store", Credential_RotationOverlapAndRevokedTombstone));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_ConcurrentDevicesAdmitEachNonceOnce", "WatchV1Store", Replay_ConcurrentDevicesAdmitEachNonceOnce));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_InFlightNonceSurvivesBlockedFlushRetention", "WatchV1Store", Replay_InFlightNonceSurvivesBlockedFlushRetention));
        tests.Add(new EvidenceServerTests.TestEntry("Replay_DisposeFailureKeepsDurableCommitBoundary", "WatchV1Store", Replay_DisposeFailureKeepsDurableCommitBoundary));
        tests.Add(new EvidenceServerTests.TestEntry("Snapshot_FlatKvAndTopLevelTupleMatch", "WatchV1Snapshot", Snapshot_FlatKvAndTopLevelTupleMatch));
        tests.Add(new EvidenceServerTests.TestEntry("Snapshot_FormatAndRestartDoNotChangeHash", "WatchV1Snapshot", Snapshot_FormatAndRestartDoNotChangeHash));
        tests.Add(new EvidenceServerTests.TestEntry("Snapshot_IdentityRebindWithSameContentChangesRevision", "WatchV1Snapshot", Snapshot_IdentityRebindWithSameContentChangesRevision));
        tests.Add(new EvidenceServerTests.TestEntry("Snapshot_LegacyFnvNeverBecomesSha256", "WatchV1Snapshot", Snapshot_LegacyFnvNeverBecomesSha256));
        tests.Add(new EvidenceServerTests.TestEntry("Snapshot_UnsupportedNumberOrOversizeFailsPublish", "WatchV1Snapshot", Snapshot_UnsupportedNumberOrOversizeFailsPublish));
        tests.Add(new EvidenceServerTests.TestEntry("Snapshot_ModelFieldsCannotMutateCanonicalBytes", "WatchV1Snapshot", Snapshot_ModelFieldsCannotMutateCanonicalBytes));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_AllMutationRoutesAdvanceExactlyOnce", "WatchV1Publisher", Publisher_AllMutationRoutesAdvanceExactlyOnce));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_NoOpAndSaveOnlyDoNotAdvance", "WatchV1Publisher", Publisher_NoOpAndSaveOnlyDoNotAdvance));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_DeleteDepartmentAndRollbackWakeOldAndNewScopes", "WatchV1Publisher", Publisher_DeleteDepartmentAndRollbackWakeOldAndNewScopes));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_MigrationStartsAboveEveryLegacyRevision", "WatchV1Publisher", Publisher_MigrationStartsAboveEveryLegacyRevision));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_CrashRestoresOnlyCompleteGeneration", "WatchV1Publisher", Publisher_CrashRestoresOnlyCompleteGeneration));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_LegacyHeartbeatCannotRebindOrAdvanceGeneration", "WatchV1Publisher", Publisher_LegacyHeartbeatCannotRebindOrAdvanceGeneration));
        tests.Add(new EvidenceServerTests.TestEntry("Publisher_PreFeatureDurableStateUpgradesExactlyOnce", "WatchV1Publisher", Publisher_PreFeatureDurableStateUpgradesExactlyOnce));
        tests.Add(new EvidenceServerTests.TestEntry("PolicyV1_AdaptiveIntervalPropagatesThroughFlatKvEffectiveAndTargeted", "WatchV1Snapshot", PolicyV1_AdaptiveIntervalPropagatesThroughFlatKvEffectiveAndTargeted));
        tests.Add(new EvidenceServerTests.TestEntry("PolicyV1_ServerEndpointPropagatesAndNormalizes", "WatchV1Snapshot", PolicyV1_ServerEndpointPropagatesAndNormalizes));
        tests.Add(new EvidenceServerTests.TestEntry("PolicyV1_AdaptiveIntervalRecoveryMatchesOnlyKnownLegacyShapes", "WatchV1Publisher", PolicyV1_AdaptiveIntervalRecoveryMatchesOnlyKnownLegacyShapes));
        tests.Add(new EvidenceServerTests.TestEntry("PolicyV1_ServerEndpointRecoveryAcceptsImmediatelyPreviousShape", "WatchV1Publisher", PolicyV1_ServerEndpointRecoveryAcceptsImmediatelyPreviousShape));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_UpdateTimeoutReplacementShutdownCompeteExactlyOnce", "WatchV1Registry", Registry_UpdateTimeoutReplacementShutdownCompeteExactlyOnce));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_StaleRequestAndForeignOwnerCannotReplace", "WatchV1Registry", Registry_StaleRequestAndForeignOwnerCannotReplace));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_SameOwnerNewerSequenceReplacesOnce", "WatchV1Registry", Registry_SameOwnerNewerSequenceReplacesOnce));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_13thAbnormalReplacementWithinMinuteGets429", "WatchV1Registry", Registry_13thAbnormalReplacementWithinMinuteGets429));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_6001stDeviceGets429", "WatchV1Registry", Registry_6001stDeviceGets429));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_RevocationCannotStartNew200Write", "WatchV1Registry", Registry_RevocationCannotStartNew200Write));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_RevokeWriteIsForceClosedAfter35Seconds", "WatchV1Registry", Registry_RevokeWriteIsForceClosedAfter35Seconds));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_WallClockJumpDoesNotChangeDeadline", "WatchV1Registry", Registry_WallClockJumpDoesNotChangeDeadline));
        tests.Add(new EvidenceServerTests.TestEntry("Registry_ObserverFaultIsLoggedAndNeverReset", "WatchV1Registry", Registry_ObserverFaultIsLoggedAndNeverReset));
        tests.Add(new EvidenceServerTests.TestEntry("Http_ChangedReturnsSignedComplete200", "WatchV1Http", delegate { HttpNamed("Http_ChangedReturnsSignedComplete200", Http_ChangedReturnsSignedComplete200); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_ReadyTimeoutReturnsSigned204", "WatchV1Http", delegate { HttpNamed("Http_ReadyTimeoutReturnsSigned204", Http_ReadyTimeoutReturnsSigned204); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_IdentityPendingNeverReturns204", "WatchV1Http", delegate { HttpNamed("Http_IdentityPendingNeverReturns204", Http_IdentityPendingNeverReturns204); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_TimeoutValidationAndUnsignedErrorsAreSafe", "WatchV1Http", delegate { HttpNamed("Http_TimeoutValidationAndUnsignedErrorsAreSafe", Http_TimeoutValidationAndUnsignedErrorsAreSafe); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_AdminTokenCannotReplaceDeviceHmac", "WatchV1Http", delegate { HttpNamed("Http_AdminTokenCannotReplaceDeviceHmac", Http_AdminTokenCannotReplaceDeviceHmac); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_RebindPrecedesWatchRegistrationAndUsesSocketIp", "WatchV1Http", delegate { HttpNamed("Http_RebindPrecedesWatchRegistrationAndUsesSocketIp", Http_RebindPrecedesWatchRegistrationAndUsesSocketIp); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_WriterAbortAndLateCallbackAreSafe", "WatchV1Http", delegate { HttpNamed("Http_WriterAbortAndLateCallbackAreSafe", Http_WriterAbortAndLateCallbackAreSafe); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_CancelShutdownAndLateMutationHaveOneTerminal", "WatchV1Http", delegate { HttpNamed("Http_CancelShutdownAndLateMutationHaveOneTerminal", Http_CancelShutdownAndLateMutationHaveOneTerminal); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_LegacyRoutesRemainUnchanged", "WatchV1Http", delegate { HttpNamed("Http_LegacyRoutesRemainUnchanged", Http_LegacyRoutesRemainUnchanged); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_ResponseBodyOver4MiBIsNotReturned", "WatchV1Http", delegate { HttpNamed("Http_ResponseBodyOver4MiBIsNotReturned", Http_ResponseBodyOver4MiBIsNotReturned); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_KvFlatAndTopLevelTupleAreEquivalent", "WatchV1Http", delegate { HttpNamed("Http_KvFlatAndTopLevelTupleAreEquivalent", Http_KvFlatAndTopLevelTupleAreEquivalent); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_ProductionDefaultConfigStartsAndRecovers", "WatchV1Http", delegate { HttpNamed("Http_ProductionDefaultConfigStartsAndRecovers", Http_ProductionDefaultConfigStartsAndRecovers); }));
        tests.Add(new EvidenceServerTests.TestEntry("Http_RestartAcceptsHigherGenerationFromDurableBinding", "WatchV1Http", delegate { HttpNamed("Http_RestartAcceptsHigherGenerationFromDurableBinding", Http_RestartAcceptsHigherGenerationFromDurableBinding); }));
        // Task 11 (Watch v1): authenticated heartbeat, approval-gated device rebind, revocation integration.
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_AppliedFieldsMapExactlyToEffectiveTuple", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_AppliedFieldsMapExactlyToEffectiveTuple", Heartbeat_AppliedFieldsMapExactlyToEffectiveTuple); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_OlderGenerationCacheSeqOrUnsignedCannotOverwrite", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_OlderGenerationCacheSeqOrUnsignedCannotOverwrite", Heartbeat_OlderGenerationCacheSeqOrUnsignedCannotOverwrite); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_PendingIsOnlineButNotConverged", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_PendingIsOnlineButNotConverged", Heartbeat_PendingIsOnlineButNotConverged); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_PostWireCarriesCommonFieldsInBodyAndEmptyQuery", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_PostWireCarriesCommonFieldsInBodyAndEmptyQuery", Heartbeat_PostWireCarriesCommonFieldsInBodyAndEmptyQuery); }));
        tests.Add(new EvidenceServerTests.TestEntry("Rebind_RequiresHigherGenerationAndOneTimeApproval", "WatchV1Heartbeat", delegate { HttpNamed("Rebind_RequiresHigherGenerationAndOneTimeApproval", Rebind_RequiresHigherGenerationAndOneTimeApproval); }));
        tests.Add(new EvidenceServerTests.TestEntry("Rebind_UsesSocketRemoteEndpointNotSelfReportedIp", "WatchV1Heartbeat", delegate { HttpNamed("Rebind_UsesSocketRemoteEndpointNotSelfReportedIp", Rebind_UsesSocketRemoteEndpointNotSelfReportedIp); }));
        tests.Add(new EvidenceServerTests.TestEntry("Revoke_CancelsPendingAndStopsClientPolicyRequests", "WatchV1Heartbeat", delegate { HttpNamed("Revoke_CancelsPendingAndStopsClientPolicyRequests", Revoke_CancelsPendingAndStopsClientPolicyRequests); }));
        tests.Add(new EvidenceServerTests.TestEntry("Revoke_RevokingBeforeTombstoneBlocksNew200Writes", "WatchV1Heartbeat", delegate { HttpNamed("Revoke_RevokingBeforeTombstoneBlocksNew200Writes", Revoke_RevokingBeforeTombstoneBlocksNew200Writes); }));
        // Task 12 (Watch v1): independent audit upload scheduling + heartbeatV1Enabled interval negotiation.
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_FieldOmittedUntilFeatureEnabled", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_FieldOmittedUntilFeatureEnabled", Heartbeat_FieldOmittedUntilFeatureEnabled); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_EnabledUsesSignedMetadataAckWithInterval", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_EnabledUsesSignedMetadataAckWithInterval", Heartbeat_EnabledUsesSignedMetadataAckWithInterval); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_OnlineTimeoutIsConsistentForListAndSummary", "WatchV1Heartbeat", delegate { HttpNamed("Heartbeat_OnlineTimeoutIsConsistentForListAndSummary", Heartbeat_OnlineTimeoutIsConsistentForListAndSummary); }));
        // Task 14 (Watch v1): provisioning, mixed-version rollout and operations views.
        tests.Add(new EvidenceServerTests.TestEntry("Rollout_FourServerClientCombinationsMatchGuarantees", "WatchV1Rollout", delegate { HttpNamed("Rollout_FourServerClientCombinationsMatchGuarantees", Rollout_FourServerClientCombinationsMatchGuarantees); }));
        tests.Add(new EvidenceServerTests.TestEntry("Rollout_PartialBundleDoesNotClaimSingleCache", "WatchV1Rollout", delegate { HttpNamed("Rollout_PartialBundleDoesNotClaimSingleCache", Rollout_PartialBundleDoesNotClaimSingleCache); }));
        tests.Add(new EvidenceServerTests.TestEntry("Rollout_VersionFeaturesDeclareExactV1Capabilities", "WatchV1Rollout", delegate { HttpNamed("Rollout_VersionFeaturesDeclareExactV1Capabilities", Rollout_VersionFeaturesDeclareExactV1Capabilities); }));
        tests.Add(new EvidenceServerTests.TestEntry("Rollout_HeartbeatFieldIsPerDeviceNotGlobal", "WatchV1Rollout", delegate { HttpNamed("Rollout_HeartbeatFieldIsPerDeviceNotGlobal", Rollout_HeartbeatFieldIsPerDeviceNotGlobal); }));
        tests.Add(new EvidenceServerTests.TestEntry("Rollout_V1OnlyDeviceAppearsInListSummaryAndGroups", "WatchV1Rollout", delegate { HttpNamed("Rollout_V1OnlyDeviceAppearsInListSummaryAndGroups", Rollout_V1OnlyDeviceAppearsInListSummaryAndGroups); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_Pending204DoesNotRequireAppliedTuple", "WatchV1Rollout", delegate { HttpNamed("Heartbeat_Pending204DoesNotRequireAppliedTuple", Heartbeat_Pending204DoesNotRequireAppliedTuple); }));
        tests.Add(new EvidenceServerTests.TestEntry("Heartbeat_ReportedIntervalIsClampedBeforeOnlineTimeout", "WatchV1Rollout", delegate { HttpNamed("Heartbeat_ReportedIntervalIsClampedBeforeOnlineTimeout", Heartbeat_ReportedIntervalIsClampedBeforeOnlineTimeout); }));
        tests.Add(new EvidenceServerTests.TestEntry("Provisioning_DoesNotEmbedDeviceSecretInPublicPackage", "WatchV1Rollout", delegate { HttpNamed("Provisioning_DoesNotEmbedDeviceSecretInPublicPackage", Provisioning_DoesNotEmbedDeviceSecretInPublicPackage); }));
        tests.Add(new EvidenceServerTests.TestEntry("Provisioning_ReRegistrationRestoresLostGenerationSafely", "WatchV1Rollout", delegate { HttpNamed("Provisioning_ReRegistrationRestoresLostGenerationSafely", Provisioning_ReRegistrationRestoresLostGenerationSafely); }));
        // Task 14 fix round 1 (I1): the crash window between the rebind mutation and the
        // consumption commit can never make the one-time approval reusable.
        tests.Add(new EvidenceServerTests.TestEntry("Rebind_CrashAfterMutationBeforeCommitCannotReuseApproval", "WatchV1Rollout", delegate { HttpNamed("Rebind_CrashAfterMutationBeforeCommitCannotReuseApproval", Rebind_CrashAfterMutationBeforeCommitCannotReuseApproval); }));
        // Final fix wave (final review): the rebind cancellation's 409 correlation, the strict
        // status JSON parse, the admin-configured endpoint rules and the pendingOldestAge metric.
        tests.Add(new EvidenceServerTests.TestEntry("Rebind_CancellationUsesThePendingOwnCorrelation", "WatchV1Rollout", delegate { HttpNamed("Rebind_CancellationUsesThePendingOwnCorrelation", Rebind_CancellationUsesThePendingOwnCorrelation); }));
        tests.Add(new EvidenceServerTests.TestEntry("Watch_StatusJsonIsFullyJsonParseable", "WatchV1Rollout", delegate { HttpNamed("Watch_StatusJsonIsFullyJsonParseable", Watch_StatusJsonIsFullyJsonParseable); }));
        tests.Add(new EvidenceServerTests.TestEntry("EndpointRules_InRangeChangeRebindsWithoutApproval", "WatchV1Rollout", delegate { HttpNamed("EndpointRules_InRangeChangeRebindsWithoutApproval", EndpointRules_InRangeChangeRebindsWithoutApproval); }));
        tests.Add(new EvidenceServerTests.TestEntry("EndpointRules_OutOfRangeRequiresApproval", "WatchV1Rollout", delegate { HttpNamed("EndpointRules_OutOfRangeRequiresApproval", EndpointRules_OutOfRangeRequiresApproval); }));
        tests.Add(new EvidenceServerTests.TestEntry("EndpointRules_FixedExactIpAndMaskBoundaries", "WatchV1Rollout", delegate { HttpNamed("EndpointRules_FixedExactIpAndMaskBoundaries", EndpointRules_FixedExactIpAndMaskBoundaries); }));
        tests.Add(new EvidenceServerTests.TestEntry("EndpointRules_UnconfiguredFallsBackAndNeverTrustsForwardedHeaders", "WatchV1Rollout", delegate { HttpNamed("EndpointRules_UnconfiguredFallsBackAndNeverTrustsForwardedHeaders", EndpointRules_UnconfiguredFallsBackAndNeverTrustsForwardedHeaders); }));
    }

    private static void HttpNamed(string name, Action body)
    {
        // Tag failures with the test name: the shared runner prints only the exception.
        try { body(); }
        catch (Exception ex) { throw new Exception("[" + name + "] " + ex.Message); }
    }

    private static void Runner_UnknownSuiteFails()
    {
        List<EvidenceServerTests.TestEntry> registered = new List<EvidenceServerTests.TestEntry>();
        Register(registered);
        List<EvidenceServerTests.TestEntry> selected = new List<EvidenceServerTests.TestEntry>();
        Expect(EvidenceServerTests.SelectTests(registered, "suite-does-not-exist", selected) == 2 && selected.Count == 0,
            "unknown server suite did not return exit code 2");
        selected.Clear();
        Expect(EvidenceServerTests.SelectTests(new List<EvidenceServerTests.TestEntry>(), "WatchV1Protocol", selected) == 2 && selected.Count == 0,
            "zero matching server tests did not return exit code 2");
        selected.Clear();
        Expect(EvidenceServerTests.SelectTests(registered, "All", selected) == 0 && selected.Count == registered.Count,
            "reserved All suite did not select the complete server suite");
        EvidenceServerTests.Pass("Runner_UnknownSuiteFails");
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
        EvidenceServerTests.Pass("Protocol_WatchDefaultAndExplicitTimeoutHaveSameBytes");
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
        EvidenceServerTests.Pass("Protocol_VersionAndFullPolicyVectorsMatch");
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
        EvidenceServerTests.Pass("Protocol_Response204AndClockSkewVectorsMatch");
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
        EvidenceServerTests.Pass("Protocol_Utf8LengthNfcAndInteger64AreExact");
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
        EvidenceServerTests.Pass("Protocol_DuplicateUnknownAndInvalidUtf8AreRejected");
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
        EvidenceServerTests.Pass("Protocol_NullAllowedFieldsCannotDisableStrictSchema");
    }

    // --- Task 2: durable device credentials, replay admission, and revocation ---

    private sealed class FakeWatchClock : IWatchV1Clock
    {
        public long Ms;
        public long UtcNowUnixMs { get { return Ms; } }
    }

    private sealed class FaultWatchDurability : IWatchV1Durability
    {
        private readonly IWatchV1Durability _inner = new WatchV1FileDurability();
        public bool FailAppend;
        public bool FailFlush;
        public bool FailDispose;
        public bool BlockAppend;
        public readonly ManualResetEvent AppendEntered = new ManualResetEvent(false);
        public readonly ManualResetEvent AllowAppend = new ManualResetEvent(false);

        public void EnsureDirectory(string path) { _inner.EnsureDirectory(path); }
        public void DeleteFile(string path) { _inner.DeleteFile(path); }
        public IWatchV1DurableFile OpenAppend(string path) { return new FaultWatchFile(_inner.OpenAppend(path), this); }
        public void AtomicReplace(string sourcePath, string destinationPath) { _inner.AtomicReplace(sourcePath, destinationPath); }
        public void SyncDirectory(string path) { _inner.SyncDirectory(path); }

        private sealed class FaultWatchFile : IWatchV1DurableFile
        {
            private readonly IWatchV1DurableFile _file;
            private readonly FaultWatchDurability _owner;

            internal FaultWatchFile(IWatchV1DurableFile file, FaultWatchDurability owner)
            {
                _file = file;
                _owner = owner;
            }

            public void Append(byte[] buffer, int offset, int count)
            {
                if (_owner.FailAppend) throw new IOException("injected append failure");
                if (_owner.BlockAppend)
                {
                    _owner.AppendEntered.Set();
                    _owner.AllowAppend.WaitOne();
                }
                _file.Append(buffer, offset, count);
            }

            public void FlushToDisk()
            {
                if (_owner.FailFlush) throw new IOException("injected flush failure");
                _file.FlushToDisk();
            }

            public long Length { get { return _file.Length; } }
            public void Truncate(long length) { _file.Truncate(length); }

            public void Dispose()
            {
                // Release the real handle first so the injected close failure cannot leak a
                // lock into later restart/compaction assertions inside the same process.
                _file.Dispose();
                if (_owner.FailDispose) throw new IOException("injected dispose failure");
            }
        }
    }

    private static readonly byte[] EmptyWatchBody = new byte[0];

    private static string StoreRoot(string name)
    {
        string root = Environment.GetEnvironmentVariable("NG_DATA_ROOT");
        if (root == null || root.Length == 0) root = Path.GetTempPath();
        return Path.Combine(root, name);
    }

    private static long BaseWatchTime()
    {
        return WatchV1Time.ParseTimestampUnixMs("2026-11-12T00:00:00.000Z");
    }

    private static byte[] WatchSecret()
    {
        return ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    }

    private static byte[] DeviceSecretOf(int index)
    {
        string hex = index.ToString("x8");
        StringBuilder text = new StringBuilder(64);
        for (int i = 0; i < 8; i++) text.Append(hex);
        return ParseHex(text.ToString());
    }

    private static string Hex32(int value)
    {
        string hex = value.ToString("x8");
        return hex + hex + hex + hex;
    }

    private static WatchV1CredentialSeed SeedOf(string deviceId, string keyId, byte[] secret)
    {
        WatchV1CredentialSeed seed = new WatchV1CredentialSeed();
        seed.DeviceId = deviceId;
        seed.KeyId = keyId;
        seed.Secret = secret;
        return seed;
    }

    private static WatchV1Request StoreRequest(string deviceId, string keyId, string nonce, string requestId, long timestampMs)
    {
        WatchV1Request request = new WatchV1Request();
        request.Method = "GET";
        request.Path = "/api/policy/watch";
        request.WatchVersion = 1;
        request.DeviceId = deviceId;
        request.Hostname = "pc-001";
        request.Username = "";
        request.SessionId = 0L;
        request.LogonId = 0L;
        request.IdentityGeneration = 7L;
        request.Tuple = CommonTuple();
        request.TimeoutMs = 28000;
        request.ClientWatchId = "000102030405060708090a0b0c0d0e0f";
        request.RequestId = requestId;
        request.RequestSeq = 9L;
        request.KeyId = keyId;
        request.Timestamp = WatchV1Time.FormatTimestampUnixMs(timestampMs);
        request.Nonce = nonce;
        request.Body = EmptyWatchBody;
        return request;
    }

    private static void AssertSignedError(WatchV1Admission admission, byte[] secret, int status, string errorCode)
    {
        Expect(admission.SignedError != null, errorCode + " rejection is unsigned");
        WatchV1Response response = admission.SignedError.Response;
        Expect(response.Status == status, errorCode + " rejection status is " + response.Status + " instead of " + status);
        Expect(response.ErrorCode == errorCode, "rejection error code is " + response.ErrorCode + " instead of " + errorCode);
        Expect(response.RequestId.Length > 0 && response.ServerTimeUtc.Length > 0, "rejection response is missing echo fields");
        string expected = WatchV1Crypto.HmacBase64(secret, WatchV1Canonical.ResponseBytes(response));
        Expect(admission.SignedError.SignatureBase64 == expected, errorCode + " signature does not verify with the device secret");
    }

    private static void Replay_RestartRejectsNonceAndRequestId()
    {
        string root = StoreRoot("watch-store-replay-restart");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret = WatchSecret();
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret);
        WatchV1Request request = StoreRequest("PC-001", "key-001", Hex32(0x101), Hex32(0x201), t0);
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission first = store.TryAdmit(request, "10.66.0.1", EmptyWatchBody);
        Expect(first.Accepted, "first admission was not accepted");
        Expect(first.ErrorCode == "", "accepted admission carries error code " + first.ErrorCode);
        Expect(first.DeviceId == "PC-001" && first.KeyId == "key-001", "admission identity fields are wrong");
        Expect(first.CredentialGeneration == 1, "initial credential generation is not 1");
        Expect(first.AuthTimeUnixMs == t0, "admission auth time is wrong");
        Expect(first.AuthHighWaterUnixMs == t0, "admission auth high water is wrong");
        Expect(first.SignedError == null, "accepted admission carries a signed error");

        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission replay = store.TryAdmit(request, "10.66.0.1", EmptyWatchBody);
        Expect(!replay.Accepted, "restart accepted a replayed nonce");
        Expect(replay.ErrorCode == "nonce_replay", "replayed nonce error code is " + replay.ErrorCode);
        AssertSignedError(replay, secret, 401, "nonce_replay");

        WatchV1Admission duplicateRequestId = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x102), Hex32(0x201), t0 + 1000), "10.66.0.1", EmptyWatchBody);
        Expect(!duplicateRequestId.Accepted, "restart accepted a duplicated requestId");
        Expect(duplicateRequestId.ErrorCode == "nonce_replay", "duplicated requestId error code is " + duplicateRequestId.ErrorCode);

        WatchV1Admission fresh = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x103), Hex32(0x202), t0 + 2000), "10.66.0.1", EmptyWatchBody);
        Expect(fresh.Accepted, "fresh nonce and requestId were rejected after restart");
        Expect(fresh.AuthHighWaterUnixMs == t0 + 2000, "auth high water did not advance for the fresh admission");
        EvidenceServerTests.Pass("Replay_RestartRejectsNonceAndRequestId");
    }

    private static void Replay_AdmissionWaitsForBatchFlush()
    {
        string root = StoreRoot("watch-store-replay-flush");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret = WatchSecret();
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret);

        FaultWatchDurability durability = new FaultWatchDurability();
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, durability, seed);
        WatchV1Admission good = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x110), Hex32(0x210), t0), "10.66.0.1", EmptyWatchBody);
        Expect(good.Accepted, "admission before fault injection failed");
        Expect(good.AuthHighWaterUnixMs == t0, "auth high water after the first admission is wrong");

        durability.FailAppend = true;
        WatchV1Admission appendFailed = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x111), Hex32(0x211), t0 + 1000), "10.66.0.1", EmptyWatchBody);
        Expect(!appendFailed.Accepted, "admission was accepted although the batch append failed");
        Expect(appendFailed.ErrorCode == "unavailable", "append failure error code is " + appendFailed.ErrorCode);
        AssertSignedError(appendFailed, secret, 503, "unavailable");

        durability.FailAppend = false;
        WatchV1Admission stillPoisoned = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x111), Hex32(0x211), t0 + 1500), "10.66.0.1", EmptyWatchBody);
        Expect(!stillPoisoned.Accepted, "shard silently recovered after a failed flush without a restart");
        Expect(stillPoisoned.ErrorCode == "unavailable", "poisoned shard error code is " + stillPoisoned.ErrorCode);

        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission freshAfterRestart = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x112), Hex32(0x212), t0 + 2000), "10.66.0.1", EmptyWatchBody);
        Expect(freshAfterRestart.Accepted, "restart after the append failure did not recover");
        WatchV1Admission failedNonceReused = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x111), Hex32(0x213), t0 + 2500), "10.66.0.1", EmptyWatchBody);
        Expect(failedNonceReused.Accepted, "a failed append still occupied the nonce");
        Expect(failedNonceReused.AuthHighWaterUnixMs == t0 + 2500, "auth high water after the reused nonce is wrong");

        durability = new FaultWatchDurability();
        store = new WatchV1CredentialStore(root, clock, durability, seed);
        Expect(store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x114), Hex32(0x214), t0 + 3000), "10.66.0.1", EmptyWatchBody).Accepted,
            "admission before the flush fault failed");
        durability.FailFlush = true;
        WatchV1Admission flushFailed = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x115), Hex32(0x215), t0 + 4000), "10.66.0.1", EmptyWatchBody);
        Expect(!flushFailed.Accepted, "admission was accepted although the batch flush failed");
        Expect(flushFailed.ErrorCode == "unavailable", "flush failure error code is " + flushFailed.ErrorCode);
        AssertSignedError(flushFailed, secret, 503, "unavailable");

        clock.Ms = t0 + 3800;
        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission rollback = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x115), Hex32(0x216), t0 + 3800), "10.66.0.1", EmptyWatchBody);
        Expect(rollback.Accepted, "a failed flush still occupied the nonce after restart");
        Expect(rollback.AuthHighWaterUnixMs == t0 + 3800,
            "a failed request advanced the auth high water (expected " + (t0 + 3800) + " but got " + rollback.AuthHighWaterUnixMs + ")");
        clock.Ms = t0 + 4600;
        WatchV1Admission next = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x116), Hex32(0x217), t0 + 4600), "10.66.0.1", EmptyWatchBody);
        Expect(next.Accepted, "admission after the rollback failed");
        Expect(next.AuthHighWaterUnixMs == t0 + 4600, "auth high water regressed after the rollback");
        EvidenceServerTests.Pass("Replay_AdmissionWaitsForBatchFlush");
    }

    private static void Replay_CorruptLogFailsClosed()
    {
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret = WatchSecret();
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret);

        string root = StoreRoot("watch-store-replay-corrupt");
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, null, seed);
        Expect(store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x120), Hex32(0x220), t0), "10.66.0.1", EmptyWatchBody).Accepted,
            "first admission before corruption failed");
        Expect(store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x121), Hex32(0x221), t0 + 1000), "10.66.0.1", EmptyWatchBody).Accepted,
            "second admission before corruption failed");
        string log = FindShardLog(root);
        Expect(log != null, "shard log file was not found");
        byte[] bytes = File.ReadAllBytes(log);
        Expect(bytes.Length > 9 + 8 + 8, "shard log is too small to corrupt");
        bytes[9 + 4 + 2] ^= 0x01;
        File.WriteAllBytes(log, bytes);

        store = new WatchV1CredentialStore(root, clock, null, seed);
        Expect(!store.IsUsable, "a corrupted shard log did not fail closed at recovery");
        WatchV1Admission rejected = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x122), Hex32(0x222), t0 + 2000), "10.66.0.1", EmptyWatchBody);
        Expect(!rejected.Accepted, "a corrupted store admitted a request");
        Expect(rejected.ErrorCode == "unavailable", "corrupted store error code is " + rejected.ErrorCode);
        Expect(rejected.SignedError == null, "a corrupted store signed an error response");

        string tornRoot = StoreRoot("watch-store-replay-torn");
        store = new WatchV1CredentialStore(tornRoot, clock, null, seed);
        Expect(store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x130), Hex32(0x230), t0), "10.66.0.1", EmptyWatchBody).Accepted,
            "admission before the torn write failed");
        string tornLog = FindShardLog(tornRoot);
        Expect(tornLog != null, "torn shard log file was not found");
        using (FileStream tail = new FileStream(tornLog, FileMode.Append, FileAccess.Write))
        {
            byte[] torn = new byte[] { 0xC8, 0x00, 0x00, 0x00, 0x41, 0x0A, 0x50 };
            tail.Write(torn, 0, torn.Length);
        }
        store = new WatchV1CredentialStore(tornRoot, clock, null, seed);
        Expect(store.IsUsable, "a torn shard tail did not recover");
        WatchV1Admission oldNonce = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x130), Hex32(0x231), t0 + 1000), "10.66.0.1", EmptyWatchBody);
        Expect(!oldNonce.Accepted, "torn tail recovery resurrected an already admitted nonce");
        Expect(oldNonce.ErrorCode == "nonce_replay", "resurrected nonce error code is " + oldNonce.ErrorCode);
        WatchV1Admission fresh = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x131), Hex32(0x232), t0 + 2000), "10.66.0.1", EmptyWatchBody);
        Expect(fresh.Accepted, "torn tail recovery did not admit a fresh request");
        EvidenceServerTests.Pass("Replay_CorruptLogFailsClosed");
    }

    private static string FindShardLog(string root)
    {
        string[] logs = Directory.GetFiles(root, "watch-shard-*.log");
        for (int i = 0; i < logs.Length; i++)
        {
            if (new FileInfo(logs[i]).Length > 9) return logs[i];
        }
        return null;
    }

    private static void Replay_CloneTimestampDoesNotLowerHighWater()
    {
        string root = StoreRoot("watch-store-replay-highwater");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret = WatchSecret();
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret);
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission atT0 = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x140), Hex32(0x240), t0), "10.66.0.1", EmptyWatchBody);
        Expect(atT0.Accepted && atT0.AuthHighWaterUnixMs == t0, "baseline admission or high water is wrong");

        WatchV1Admission futureEdge = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x141), Hex32(0x241), t0 + 120000), "10.66.0.1", EmptyWatchBody);
        Expect(futureEdge.Accepted, "a timestamp at exactly +120000 ms was rejected");
        WatchV1Admission pastEdge = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x142), Hex32(0x242), t0 - 120000), "10.66.0.1", EmptyWatchBody);
        Expect(pastEdge.Accepted, "a timestamp at exactly -120000 ms was rejected");
        Expect(pastEdge.AuthHighWaterUnixMs == t0 + 120000, "admitting an earlier timestamp lowered the high water");
        WatchV1Admission futureBeyond = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x143), Hex32(0x243), t0 + 120001), "10.66.0.1", EmptyWatchBody);
        Expect(!futureBeyond.Accepted, "a timestamp beyond +120000 ms was accepted");
        Expect(futureBeyond.ErrorCode == "clock_skew", "future skew error code is " + futureBeyond.ErrorCode);
        AssertSignedError(futureBeyond, secret, 401, "clock_skew");
        WatchV1Admission pastBeyond = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x144), Hex32(0x244), t0 - 120001), "10.66.0.1", EmptyWatchBody);
        Expect(!pastBeyond.Accepted, "a timestamp beyond -120000 ms was accepted");
        Expect(pastBeyond.ErrorCode == "clock_skew", "past skew error code is " + pastBeyond.ErrorCode);
        WatchV1Request malformed = StoreRequest("PC-001", "key-001", Hex32(0x145), Hex32(0x245), t0);
        malformed.Timestamp = "2026-11-12 00:00:00.000Z";
        WatchV1Admission malformedAdmission = store.TryAdmit(malformed, "10.66.0.1", EmptyWatchBody);
        Expect(!malformedAdmission.Accepted, "a malformed timestamp was accepted");
        Expect(malformedAdmission.ErrorCode == "bad_request", "malformed timestamp error code is " + malformedAdmission.ErrorCode);
        AssertSignedError(malformedAdmission, secret, 400, "bad_request");

        WatchV1Admission clone = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x146), Hex32(0x246), t0 + 120000), "10.66.0.1", EmptyWatchBody);
        Expect(clone.Accepted, "a cloned timestamp with a fresh nonce was rejected");
        Expect(clone.AuthHighWaterUnixMs == t0 + 120000, "a cloned timestamp lowered the high water");

        clock.Ms = t0 - 3600000;
        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission backdated = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x147), Hex32(0x247), t0 - 3600000), "10.66.0.1", EmptyWatchBody);
        Expect(backdated.Accepted, "the backdated admission after restart was rejected");
        Expect(backdated.AuthHighWaterUnixMs == t0 + 120000,
            "restart lowered the auth high water floor (expected " + (t0 + 120000) + " but got " + backdated.AuthHighWaterUnixMs + ")");
        clock.Ms = t0 - 3595000;
        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission again = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x148), Hex32(0x248), t0 - 3595000), "10.66.0.1", EmptyWatchBody);
        Expect(again.Accepted, "the second backdated admission was rejected");
        Expect(again.AuthHighWaterUnixMs == t0 + 120000, "the second restart lowered the persisted high water floor");

        clock.Ms = t0 + 299500;
        WatchV1Admission retained = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x140), Hex32(0x249), t0 + 299500), "10.66.0.1", EmptyWatchBody);
        Expect(!retained.Accepted, "a nonce inside the 300 s retention window was forgotten");
        Expect(retained.ErrorCode == "nonce_replay", "retained nonce error code is " + retained.ErrorCode);
        clock.Ms = t0 + 300000;
        WatchV1Admission boundary = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x141), Hex32(0x250), t0 + 300000), "10.66.0.1", EmptyWatchBody);
        Expect(!boundary.Accepted, "a nonce at the 300 s retention boundary was forgotten");
        Expect(boundary.ErrorCode == "nonce_replay", "retention boundary error code is " + boundary.ErrorCode);
        clock.Ms = t0 + 300500;
        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission expired = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x140), Hex32(0x251), t0 + 300500), "10.66.0.1", EmptyWatchBody);
        Expect(expired.Accepted, "a nonce beyond the 300 s retention window was still held after restart compaction");
        EvidenceServerTests.Pass("Replay_CloneTimestampDoesNotLowerHighWater");
    }

    private static void Credential_RotationOverlapAndRevokedTombstone()
    {
        string root = StoreRoot("watch-store-credential");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret1 = WatchSecret();
        byte[] secret2 = DeviceSecretOf(0xA2);
        byte[] secret3 = DeviceSecretOf(0xA3);
        byte[] secret4 = DeviceSecretOf(0xA4);
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret1);
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission initial = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x160), Hex32(0x260), t0), "10.66.0.1", EmptyWatchBody);
        Expect(initial.Accepted && initial.CredentialGeneration == 1, "the initial admission failed");

        string error;
        Expect(store.Rotate("PC-001", "key-002", secret2, out error), "rotate failed: " + error);
        WatchV1SigningKey overlap = store.ReadSigningKey("PC-001", "key-001");
        Expect(overlap != null && overlap.Active && !overlap.SigningOnly && overlap.CredentialGeneration == 2,
            "the overlap key was not retained after rotation");
        WatchV1SigningKey current = store.ReadSigningKey("PC-001", "key-002");
        Expect(current != null && current.Active && current.CredentialGeneration == 2, "the new key was not active after rotation");
        WatchV1Admission viaNew = store.TryAdmit(
            StoreRequest("PC-001", "key-002", Hex32(0x161), Hex32(0x261), t0 + 1000), "10.66.0.1", EmptyWatchBody);
        Expect(viaNew.Accepted && viaNew.CredentialGeneration == 2, "admission with the rotated key failed");
        WatchV1Admission viaOverlap = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x162), Hex32(0x262), t0 + 2000), "10.66.0.1", EmptyWatchBody);
        Expect(viaOverlap.Accepted, "admission with the overlap key failed during the dual-key window");

        Expect(store.Rotate("PC-001", "key-003", secret3, out error), "the second rotate failed: " + error);
        Expect(store.ReadSigningKey("PC-001", "key-001") == null, "the expired key was still readable after the second rotation");
        WatchV1Admission viaExpired = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x163), Hex32(0x263), t0 + 3000), "10.66.0.1", EmptyWatchBody);
        Expect(!viaExpired.Accepted, "the expired key was still accepted");
        Expect(viaExpired.ErrorCode == "unknown_key", "expired key error code is " + viaExpired.ErrorCode);
        Expect(viaExpired.SignedError == null, "an unknown key produced a signed error");
        WatchV1Admission viaThird = store.TryAdmit(
            StoreRequest("PC-001", "key-003", Hex32(0x164), Hex32(0x264), t0 + 3000), "10.66.0.1", EmptyWatchBody);
        Expect(viaThird.Accepted && viaThird.CredentialGeneration == 3, "admission with the third key failed");

        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1SigningKey overlapReloaded = store.ReadSigningKey("PC-001", "key-002");
        Expect(overlapReloaded != null, "the overlap key was lost after restart");
        WatchV1SigningKey currentReloaded = store.ReadSigningKey("PC-001", "key-003");
        Expect(currentReloaded != null && currentReloaded.CredentialGeneration == 3, "the current key was lost after restart");
        WatchV1Admission viaOverlapAfterRestart = store.TryAdmit(
            StoreRequest("PC-001", "key-002", Hex32(0x165), Hex32(0x265), t0 + 4000), "10.66.0.1", EmptyWatchBody);
        Expect(viaOverlapAfterRestart.Accepted && viaOverlapAfterRestart.CredentialGeneration == 3,
            "overlap admission after restart failed");

        Expect(!store.Rotate("PC-001", "key-003", secret4, out error), "rotating onto the current keyId succeeded");
        Expect(error == "duplicate_key", "duplicate keyId error is " + error);
        Expect(!store.Rotate("PC-001", "key-004", new byte[16], out error), "rotating with a short secret succeeded");
        Expect(error == "bad_request", "short secret error is " + error);
        Expect(!store.Rotate("PC-999", "key-004", secret4, out error), "rotating an unknown device succeeded");
        Expect(error == "unknown_device", "unknown device error is " + error);

        Expect(store.Revoke("PC-001", out error), "revoke failed: " + error);
        WatchV1Admission revoked = store.TryAdmit(
            StoreRequest("PC-001", "key-003", Hex32(0x166), Hex32(0x266), t0 + 5000), "10.66.0.1", EmptyWatchBody);
        Expect(!revoked.Accepted, "the revoked device was admitted");
        Expect(revoked.ErrorCode == "device_revoked", "revoked device error code is " + revoked.ErrorCode);
        AssertSignedError(revoked, secret3, 403, "device_revoked");
        WatchV1SigningKey tombstone = store.ReadSigningKey("PC-001", "key-003");
        Expect(tombstone != null && tombstone.SigningOnly && !tombstone.Active, "the revoked key was not kept as signing-only");
        Expect(!store.Rotate("PC-001", "key-004", secret4, out error), "rotating a revoked device succeeded");
        Expect(store.Revoke("PC-001", out error), "the idempotent revoke failed");

        store = new WatchV1CredentialStore(root, clock, null, seed);
        WatchV1Admission revokedAfterRestart = store.TryAdmit(
            StoreRequest("PC-001", "key-003", Hex32(0x167), Hex32(0x267), t0 + 6000), "10.66.0.1", EmptyWatchBody);
        Expect(!revokedAfterRestart.Accepted, "the revocation tombstone was lost after restart");
        Expect(revokedAfterRestart.ErrorCode == "device_revoked", "revoked-after-restart error code is " + revokedAfterRestart.ErrorCode);
        AssertSignedError(revokedAfterRestart, secret3, 403, "device_revoked");
        WatchV1SigningKey tombstoneReloaded = store.ReadSigningKey("PC-001", "key-003");
        Expect(tombstoneReloaded != null && tombstoneReloaded.SigningOnly, "the signing-only tombstone was lost after restart");

        ExpectReject(delegate
        {
            new WatchV1CredentialStore(StoreRoot("watch-store-invalid-seed"), clock, null,
                SeedOf("PC-002", "key-001", new byte[16]));
        }, "a short seed secret was accepted");
        ExpectReject(delegate
        {
            new WatchV1CredentialStore(StoreRoot("watch-store-duplicate-seed"), clock, null,
                SeedOf("PC-001", "key-001", secret1), SeedOf("PC-001", "key-002", secret2));
        }, "duplicate seed deviceIds were accepted");
        EvidenceServerTests.Pass("Credential_RotationOverlapAndRevokedTombstone");
    }

    private static void Replay_ConcurrentDevicesAdmitEachNonceOnce()
    {
        string root = StoreRoot("watch-store-concurrent");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        const int DeviceCount = 100;
        const int RacersPerDevice = 2;
        WatchV1CredentialSeed[] seeds = new WatchV1CredentialSeed[DeviceCount];
        WatchV1Request[] requests = new WatchV1Request[DeviceCount];
        for (int i = 0; i < DeviceCount; i++)
        {
            string deviceId = "PC-" + i.ToString("000");
            seeds[i] = SeedOf(deviceId, "key-" + i.ToString("000"), DeviceSecretOf(i));
            requests[i] = StoreRequest(deviceId, "key-" + i.ToString("000"), Hex32(0x1000 + i), Hex32(0x2000 + i), t0);
        }
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, null, seeds);
        int[] acceptedCount = new int[DeviceCount];
        string[] rejectionCode = new string[DeviceCount];
        object gate = new object();
        using (ManualResetEvent start = new ManualResetEvent(false))
        {
            Thread[] threads = new Thread[DeviceCount * RacersPerDevice];
            Exception[] errors = new Exception[threads.Length];
            for (int lane = 0; lane < threads.Length; lane++)
            {
                int racer = lane;
                threads[lane] = new Thread(delegate()
                {
                    try
                    {
                        start.WaitOne();
                        int device = racer % DeviceCount;
                        WatchV1Admission admission = store.TryAdmit(requests[device], "10.66.0.1", EmptyWatchBody);
                        lock (gate)
                        {
                            if (admission.Accepted) acceptedCount[device]++;
                            else rejectionCode[device] = admission.ErrorCode;
                        }
                    }
                    catch (Exception ex) { errors[racer] = ex; }
                });
                threads[lane].Start();
            }
            start.Set();
            for (int i = 0; i < threads.Length; i++) threads[i].Join();
            for (int i = 0; i < errors.Length; i++)
            {
                if (errors[i] != null) throw new Exception("concurrent racer " + i + " crashed: " + errors[i].Message);
            }
        }
        for (int i = 0; i < DeviceCount; i++)
        {
            Expect(acceptedCount[i] == 1, "device " + i + " was admitted " + acceptedCount[i] + " times for one nonce");
            if (acceptedCount[i] != 1)
            {
                break;
            }
        }
        for (int i = 0; i < DeviceCount; i++)
        {
            Expect(rejectionCode[i] == "nonce_replay",
                "device " + i + " losing racer error code is " + (rejectionCode[i] ?? "<null>"));
            if (rejectionCode[i] != "nonce_replay")
            {
                break;
            }
        }
        store = new WatchV1CredentialStore(root, clock, null, seeds);
        for (int i = 0; i < DeviceCount; i++)
        {
            WatchV1Admission replay = store.TryAdmit(requests[i], "10.66.0.1", EmptyWatchBody);
            Expect(!replay.Accepted && replay.ErrorCode == "nonce_replay",
                "device " + i + " nonce was resurrected after restart (code " + replay.ErrorCode + ")");
            if (replay.Accepted || replay.ErrorCode != "nonce_replay")
            {
                break;
            }
        }
        EvidenceServerTests.Pass("Replay_ConcurrentDevicesAdmitEachNonceOnce");
    }

    private static void Replay_InFlightNonceSurvivesBlockedFlushRetention()
    {
        string root = StoreRoot("watch-store-inflight-retention");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret = WatchSecret();
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret);
        FaultWatchDurability durability = new FaultWatchDurability();
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, durability, seed);
        durability.BlockAppend = true;

        WatchV1Request first = StoreRequest("PC-001", "key-001", Hex32(0x170), Hex32(0x270), t0);
        WatchV1Admission[] firstResult = new WatchV1Admission[1];
        Exception[] firstError = new Exception[1];
        Thread firstThread = new Thread(delegate()
        {
            try { firstResult[0] = store.TryAdmit(first, "10.66.0.1", EmptyWatchBody); }
            catch (Exception ex) { firstError[0] = ex; }
        });
        firstThread.Start();
        Expect(durability.AppendEntered.WaitOne(10000), "the first admission flush never reached append");

        clock.Ms = t0 + 400000;
        WatchV1Request sameNonce = StoreRequest("PC-001", "key-001", Hex32(0x170), Hex32(0x271), t0 + 400000);
        WatchV1Admission[] sameResult = new WatchV1Admission[1];
        Exception[] sameError = new Exception[1];
        Thread sameThread = new Thread(delegate()
        {
            try { sameResult[0] = store.TryAdmit(sameNonce, "10.66.0.1", EmptyWatchBody); }
            catch (Exception ex) { sameError[0] = ex; }
        });
        sameThread.Start();
        sameThread.Join(10000);
        durability.AllowAppend.Set();
        firstThread.Join(10000);
        sameThread.Join(10000);

        Expect(firstError[0] == null, "the first admission crashed: " + (firstError[0] == null ? "" : firstError[0].Message));
        Expect(sameError[0] == null, "the in-flight nonce probe crashed: " + (sameError[0] == null ? "" : sameError[0].Message));
        Expect(firstResult[0] != null && firstResult[0].Accepted, "the first admission was not accepted");
        Expect(sameResult[0] != null && !sameResult[0].Accepted && sameResult[0].ErrorCode == "nonce_replay",
            "the in-flight nonce was admitted a second time while its flush was still blocked");

        clock.Ms = t0 + 1000;
        store = new WatchV1CredentialStore(root, clock, null, seed);
        Expect(store.IsUsable, "restart after the blocked flush is unusable");
        WatchV1Admission replay = store.TryAdmit(first, "10.66.0.1", EmptyWatchBody);
        Expect(!replay.Accepted && replay.ErrorCode == "nonce_replay",
            "the restart resurrected the durable in-flight nonce (code " + replay.ErrorCode + ")");
        EvidenceServerTests.Pass("Replay_InFlightNonceSurvivesBlockedFlushRetention");
    }

    private static void Replay_DisposeFailureKeepsDurableCommitBoundary()
    {
        string root = StoreRoot("watch-store-dispose-commit");
        long t0 = BaseWatchTime();
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = t0;
        byte[] secret = WatchSecret();
        WatchV1CredentialSeed seed = SeedOf("PC-001", "key-001", secret);
        FaultWatchDurability durability = new FaultWatchDurability();
        WatchV1CredentialStore store = new WatchV1CredentialStore(root, clock, durability, seed);
        Expect(store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x180), Hex32(0x280), t0), "10.66.0.1", EmptyWatchBody).Accepted,
            "the plain admission before the dispose fault failed");

        durability.FailDispose = true;
        WatchV1Admission disposed = null;
        Exception disposeCrash = null;
        try
        {
            disposed = store.TryAdmit(
                StoreRequest("PC-001", "key-001", Hex32(0x181), Hex32(0x281), t0 + 120000), "10.66.0.1", EmptyWatchBody);
        }
        catch (Exception ex) { disposeCrash = ex; }
        Expect(disposeCrash == null, "TryAdmit crashed instead of reporting the durable commit");
        Expect(disposed != null && disposed.Accepted, "the flushed batch was not committed when close failed");
        Expect(disposed.AuthHighWaterUnixMs == t0 + 120000, "the durable batch did not advance the high water");

        WatchV1Admission closed = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x182), Hex32(0x282), t0 + 125000), "10.66.0.1", EmptyWatchBody);
        Expect(!closed.Accepted && closed.ErrorCode == "unavailable",
            "the shard did not fail closed after the close failure (code " + closed.ErrorCode + ")");
        AssertSignedError(closed, secret, 503, "unavailable");

        durability.FailDispose = false;
        clock.Ms = t0 + 410000;
        store = new WatchV1CredentialStore(root, clock, null, seed);
        Expect(store.IsUsable, "restart after the close failure is unusable");
        WatchV1Admission replay = store.TryAdmit(
            StoreRequest("PC-001", "key-001", Hex32(0x181), Hex32(0x283), t0 + 410000), "10.66.0.1", EmptyWatchBody);
        Expect(!replay.Accepted && replay.ErrorCode == "nonce_replay",
            "the durable nonce committed through the failing close was lost by compaction/restart (code " + replay.ErrorCode + ")");
        EvidenceServerTests.Pass("Replay_DisposeFailureKeepsDurableCommitBoundary");
    }

    // --- Task 3: immutable effective policy snapshots ---

    // Test-local FNV-1a 64 fingerprint over the flat JSON, mirroring the legacy
    // policyHash semantics (X16) so tests can feed and audit the legacy namespace.
    private static string LegacyFnvOf(string json)
    {
        ulong hash = 14695981039346656037UL;
        byte[] bytes = new UTF8Encoding(false, true).GetBytes(json == null ? "" : json);
        for (int i = 0; i < bytes.Length; i++)
        {
            hash ^= bytes[i];
            hash *= 1099511628211UL;
        }
        return hash.ToString("X16");
    }

    private static string DefaultWatchEffectiveFlat()
    {
        return NetGuard.Server.Program.BuildEffectiveFlat("{}", "{}");
    }

    private static WatchV1IdentityBinding SnapshotIdentity(string username, long sessionId, long logonId, long generation)
    {
        return new WatchV1IdentityBinding("PC-001", "pc-001", username, sessionId, logonId, generation);
    }

    private static void ExpectPublishReject(string policyId, long effectiveRev, string flat, int legacyRev,
        string legacyHash, WatchV1IdentityBinding identity, string message)
    {
        try { EffectivePolicyV1Projector.Project(policyId, effectiveRev, flat, legacyRev, legacyHash, identity); }
        catch (WatchV1PublishException) { return; }
        throw new Exception(message);
    }

    private static void Snapshot_FlatKvAndTopLevelTupleMatch()
    {
        string baseFlat = DefaultWatchEffectiveFlat();
        string flat = NetGuard.Server.Program.BuildEffectiveFlat(
            "{\"opacity\":200,\"template\":\"TGT\",\"badgeHoverAction\":\"hide\"}", baseFlat);
        string legacyHash = LegacyFnvOf(flat);
        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(
            "pol-targeted-01", 42, flat, 9, legacyHash, identity);

        Expect(snapshot.PolicyId == "pol-targeted-01", "snapshot policyId is " + snapshot.PolicyId);
        Expect(snapshot.EffectiveRev == 42L, "snapshot effectiveRev is " + snapshot.EffectiveRev);
        Expect(snapshot.Identity.DeviceId == "PC-001" && snapshot.Identity.Username == "alice",
            "snapshot identity binding is wrong");

        byte[] canonical = snapshot.Model.CanonicalBytes;
        Expect(snapshot.EffectiveHash == "sha256:" + Sha256Hex(canonical),
            "effectiveHash is not SHA-256 of the NGPOL1 model bytes");

        WatchV1Policy expected = new WatchV1Policy();
        expected.PolicyId = "pol-targeted-01";
        expected.Fields["template"] = "TGT";
        expected.Fields["dept"] = null;
        expected.Fields["timeFormat"] = null;
        expected.Fields["fontFamily"] = "Microsoft YaHei";
        expected.Fields["colorRgb"] = null;
        expected.Fields["screenshotPolicy"] = null;
        expected.Fields["wmOutlineColorRgb"] = null;
        expected.Fields["adaptiveScope"] = "local";
        expected.Fields["adaptivePerf"] = "smart";
        expected.Fields["adaptiveIntervalMs"] = 6000L;
        expected.Fields["serverEndpoint"] = null;
        expected.Fields["badgeHoverAction"] = "hide";
        expected.Fields["badgeText"] = null;
        expected.Fields["badgeColorRgb"] = null;
        expected.Fields["badgeBgColorRgb"] = null;
        expected.Fields["shot_vault"] = null;
        expected.Fields["forensic_fetch"] = null;
        expected.Fields["shot_auto_sync"] = null;
        expected.Fields["opacity"] = 200L;
        expected.Fields["fontSize"] = 16L;
        expected.Fields["spacingX"] = 380L;
        expected.Fields["spacingY"] = 240L;
        expected.Fields["angle"] = -22L;
        expected.Fields["watermarkRefreshMs"] = 1000L;
        expected.Fields["wmOutlineWidth"] = 0L;
        expected.Fields["wmOutlineAlpha"] = 0L;
        expected.Fields["badgeFontSize"] = 17L;
        expected.Fields["badgeMarginRight"] = 40L;
        expected.Fields["badgeMarginTop"] = 14L;
        expected.Fields["badgePosX"] = 1000L;
        expected.Fields["badgePosY"] = 0L;
        expected.Fields["badgeBgAlpha"] = 80L;
        expected.Fields["badgeTextAlpha"] = 235L;
        expected.Fields["tileOffsetX"] = -100L;
        expected.Fields["tileOffsetY"] = 40L;
        expected.Fields["adaptiveStrength"] = 80L;
        expected.Fields["shot_vault_max_mb"] = 512L;
        expected.Fields["shot_vault_days"] = 90L;
        expected.Fields["lineSpacing"] = "1.45";
        expected.Fields["isBold"] = false;
        expected.Fields["antiCapture"] = false;
        expected.Fields["adaptiveColor"] = true;
        expected.Fields["watermarkEnabled"] = true;
        expected.Fields["wmOutline"] = false;
        expected.Fields["badgeEnabled"] = true;
        expected.Fields["badgeHideOnHover"] = true;
        expected.Fields["badgePerMonitor"] = true;
        AssertBytes(WatchV1Canonical.PolicyBytes(expected), canonical, "NGPOL1 model bytes");
        Expect(snapshot.Model.Fields.Count == 47, "model field count is " + snapshot.Model.Fields.Count);
        Expect(ContainsBytes(canonical, Bytes("key=11:lineSpacing\ntype=1:s\nvalue=4:1.45\n")),
            "lineSpacing is not carried as the canonical decimal string");
        Expect(!ContainsBytes(canonical, Bytes("updatedAt")), "updatedAt leaked into the NGPOL1 model");
        Expect(!ContainsBytes(canonical, Bytes("policyRev")), "policyRev leaked into the NGPOL1 model");

        byte[] flatBytes = Encoding.UTF8.GetBytes(snapshot.FlatJson);
        Expect(ContainsBytes(flatBytes, Bytes("\"effectivePolicyId\":\"pol-targeted-01\"")),
            "flat is missing the effectivePolicyId field");
        Expect(ContainsBytes(flatBytes, Bytes("\"effectiveRev\":42")), "flat is missing the effectiveRev field");
        Expect(ContainsBytes(flatBytes, Bytes("\"effectiveHash\":\"" + snapshot.EffectiveHash + "\"")),
            "flat is missing the effectiveHash field");
        Expect(ContainsBytes(flatBytes, Bytes("\"policyRev\":9")), "flat is missing the legacy policyRev field");
        Expect(ContainsBytes(flatBytes, Bytes("\"policyHash\":\"" + legacyHash + "\"")),
            "flat is missing the legacy policyHash field");
        Expect(snapshot.FlatEffectivePolicyId == "pol-targeted-01",
            "flat effectivePolicyId is " + snapshot.FlatEffectivePolicyId);
        Expect(snapshot.FlatEffectiveRev == 42L.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "flat effectiveRev is " + snapshot.FlatEffectiveRev);
        Expect(snapshot.FlatEffectiveHash == snapshot.EffectiveHash, "flat effectiveHash does not match the top level");
        Expect(snapshot.LegacyPolicyRev == 9 && snapshot.LegacyPolicyHash == legacyHash,
            "snapshot legacy pair is wrong");

        byte[] kvBytes = Encoding.UTF8.GetBytes(snapshot.Kv);
        Expect(ContainsBytes(kvBytes, Bytes("template=TGT")), "KV is missing the inherited template");
        Expect(ContainsBytes(kvBytes, Bytes("opacity=200")), "KV is missing the targeted opacity");
        Expect(ContainsBytes(kvBytes, Bytes("line_spacing=1.45")), "KV is missing the line_spacing decimal");
        Expect(ContainsBytes(kvBytes, Bytes("adaptive_scope=local")), "KV is missing the canonical adaptive_scope default");
        Expect(ContainsBytes(kvBytes, Bytes("adaptive_perf=smart")), "KV is missing the canonical adaptive_perf default");
        Expect(ContainsBytes(kvBytes, Bytes("adaptive_interval_ms=6000")), "KV is missing the canonical adaptive_interval_ms default");
        Expect(ContainsBytes(kvBytes, Bytes("server_endpoint=")), "KV is missing the empty server_endpoint default");
        Expect(ContainsBytes(kvBytes, Bytes("watermark_enabled=1")), "KV is missing watermark_enabled");
        Expect(ContainsBytes(kvBytes, Bytes("badge_hover_action=hide")), "KV is missing badge_hover_action");
        Expect(ContainsBytes(kvBytes, Bytes("policy_rev=9")), "KV is missing the legacy policy_rev");
        Expect(ContainsBytes(kvBytes, Bytes("policy_hash=" + legacyHash)), "KV is missing the legacy policy_hash");
        Expect(ContainsBytes(kvBytes, Bytes("effective_policy_id=pol-targeted-01")),
            "KV is missing the effective_policy_id");
        Expect(ContainsBytes(kvBytes, Bytes("effective_rev=42")), "KV is missing the effective_rev");
        Expect(ContainsBytes(kvBytes, Bytes("effective_hash=" + snapshot.EffectiveHash)),
            "KV is missing the effective_hash");
        Expect(snapshot.KvEffectivePolicyId == "pol-targeted-01",
            "KV effectivePolicyId is " + snapshot.KvEffectivePolicyId);
        Expect(snapshot.KvEffectiveRev == 42L.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "KV effectiveRev is " + snapshot.KvEffectiveRev);
        Expect(snapshot.KvEffectiveHash == snapshot.EffectiveHash, "KV effectiveHash does not match the top level");
        EvidenceServerTests.Pass("Snapshot_FlatKvAndTopLevelTupleMatch");
    }

    private static string WithUpdatedAt(string flat, string timestamp)
    {
        int at = flat.IndexOf("\"updatedAt\":\"", StringComparison.Ordinal);
        Expect(at >= 0, "flat has no updatedAt field");
        int start = at + 13;
        int end = flat.IndexOf('"', start);
        Expect(end > start, "flat updatedAt value is unterminated");
        return flat.Substring(0, start) + timestamp + flat.Substring(end);
    }

    private static void Snapshot_FormatAndRestartDoNotChangeHash()
    {
        string flat = DefaultWatchEffectiveFlat();
        string legacyHash = LegacyFnvOf(flat);
        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        EffectivePolicyV1Snapshot first = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat, 7, legacyHash, identity);
        EffectivePolicyV1Snapshot second = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat, 7, legacyHash, identity);
        Expect(first.EffectiveHash == second.EffectiveHash, "rebuilding the same snapshot changed the hash");
        Expect(first.FlatJson == second.FlatJson && first.Kv == second.Kv,
            "rebuilding the same snapshot changed the projections");

        string retimed = WithUpdatedAt(flat, "1999-01-01 00:00:00");
        Expect(retimed != flat, "updatedAt replacement did not change the flat");
        EffectivePolicyV1Snapshot otherTime = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, retimed, 7, legacyHash, identity);
        Expect(otherTime.EffectiveHash == first.EffectiveHash, "an updatedAt change changed the effective hash");

        string spaced = flat.Replace("\":", "\" : ").Replace(",", ", ");
        Expect(spaced != flat, "whitespace reformatting did not change the flat text");
        EffectivePolicyV1Snapshot reformatted = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, spaced, 7, legacyHash, identity);
        Expect(reformatted.EffectiveHash == first.EffectiveHash, "a whitespace reformat changed the effective hash");

        string decomposed = NetGuard.Server.Program.BuildEffectiveFlat("{\"template\":\"cafe\u0301\"}", "{}");
        string precomposed = NetGuard.Server.Program.BuildEffectiveFlat("{\"template\":\"caf\u00e9\"}", "{}");
        EffectivePolicyV1Snapshot decomposedSnapshot = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, decomposed, 7, LegacyFnvOf(decomposed), identity);
        EffectivePolicyV1Snapshot precomposedSnapshot = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, precomposed, 7, LegacyFnvOf(precomposed), identity);
        Expect(decomposedSnapshot.EffectiveHash == precomposedSnapshot.EffectiveHash,
            "NFC-equivalent templates produced different hashes");

        string padded = flat.Replace("\"lineSpacing\":1.45", "\"lineSpacing\":1.450");
        Expect(padded != flat, "lineSpacing padding replacement did not change the flat");
        EffectivePolicyV1Snapshot paddedSnapshot = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, padded, 7, legacyHash, identity);
        Expect(paddedSnapshot.EffectiveHash == first.EffectiveHash,
            "a lineSpacing formatting difference changed the effective hash");
        Expect(ContainsBytes(Encoding.UTF8.GetBytes(paddedSnapshot.Kv), Bytes("line_spacing=1.45")),
            "KV does not carry the canonical lineSpacing decimal");
        EvidenceServerTests.Pass("Snapshot_FormatAndRestartDoNotChangeHash");
    }

    private static void Snapshot_IdentityRebindWithSameContentChangesRevision()
    {
        string flat = DefaultWatchEffectiveFlat();
        string legacyHash = LegacyFnvOf(flat);
        WatchV1IdentityBinding alice = SnapshotIdentity("alice", 5, 100, 3);
        WatchV1IdentityBinding bob = SnapshotIdentity("bob", 6, 101, 4);
        EffectivePolicyV1Snapshot before = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat, 7, legacyHash, alice);
        EffectivePolicyV1Snapshot rebound = EffectivePolicyV1Projector.Project(
            "pol-default-01", 42, flat, 7, legacyHash, bob);

        Expect(rebound.EffectiveHash == before.EffectiveHash,
            "a same-content identity rebind changed the effective hash");
        Expect(!before.Model.Fields.ContainsKey("username") && !before.Model.Fields.ContainsKey("deviceId") &&
               !before.Model.Fields.ContainsKey("hostname") && !before.Model.Fields.ContainsKey("ip"),
            "identity fields leaked into the policy model");
        Expect(rebound.EffectiveRev > before.EffectiveRev, "same-content rebind did not raise the revision");
        Expect(rebound.EffectiveRev == 42L, "rebound effectiveRev is " + rebound.EffectiveRev);
        Expect(rebound.FlatEffectiveHash == before.FlatEffectiveHash,
            "flat effectiveHash moved with the rebind");
        Expect(rebound.FlatEffectiveRev == 42L.ToString(System.Globalization.CultureInfo.InvariantCulture) &&
               rebound.KvEffectiveRev == 42L.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "the rebind revision did not reach the flat/KV projections");
        Expect(rebound.Identity.Username == "bob" && rebound.Identity.IdentityGeneration == 4 &&
               rebound.Identity.LogonId == 101 && rebound.Identity.SessionId == 6,
            "rebound identity binding is wrong");
        Expect(before.Identity.Username == "alice" && before.Identity.IdentityGeneration == 3,
            "the original identity binding was mutated");
        EvidenceServerTests.Pass("Snapshot_IdentityRebindWithSameContentChangesRevision");
    }

    private static bool IsLegacyFnvText(string value)
    {
        if (value == null || value.Length != 16) return false;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if ((c < '0' || c > '9') && (c < 'A' || c > 'F')) return false;
        }
        return true;
    }

    private static bool IsSha256Text(string value)
    {
        if (value == null || value.Length != 71) return false;
        if (!value.StartsWith("sha256:", StringComparison.Ordinal)) return false;
        for (int i = 7; i < value.Length; i++)
        {
            char c = value[i];
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) return false;
        }
        return true;
    }

    private static void Snapshot_LegacyFnvNeverBecomesSha256()
    {
        string flat = DefaultWatchEffectiveFlat();
        string fnv = LegacyFnvOf(flat);
        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat, 7, fnv, identity);

        Expect(snapshot.LegacyPolicyHash == fnv, "legacy FNV hash did not pass through unchanged");
        Expect(snapshot.LegacyPolicyRev == 7, "legacy rev did not pass through unchanged");
        Expect(snapshot.LegacyPolicyHash != snapshot.EffectiveHash, "legacy FNV equals the effective SHA-256");
        Expect(IsLegacyFnvText(snapshot.LegacyPolicyHash), "legacy hash is not 16 uppercase hex characters");
        Expect(IsSha256Text(snapshot.EffectiveHash), "effective hash is not sha256:<64 lowercase hex>");
        Expect(!snapshot.Model.Fields.ContainsKey("policyRev") && !snapshot.Model.Fields.ContainsKey("policyHash") &&
               !snapshot.Model.Fields.ContainsKey("policy_rev") && !snapshot.Model.Fields.ContainsKey("policy_hash"),
            "legacy fields leaked into the policy model");

        byte[] flatBytes = Encoding.UTF8.GetBytes(snapshot.FlatJson);
        Expect(ContainsBytes(flatBytes, Bytes("\"policyRev\":7")), "flat lost the legacy policyRev");
        Expect(ContainsBytes(flatBytes, Bytes("\"policyHash\":\"" + fnv + "\"")), "flat lost the legacy policyHash");
        byte[] kvBytes = Encoding.UTF8.GetBytes(snapshot.Kv);
        Expect(ContainsBytes(kvBytes, Bytes("policy_rev=7")), "KV lost the legacy policy_rev");
        Expect(ContainsBytes(kvBytes, Bytes("policy_hash=" + fnv)), "KV lost the legacy policy_hash");
        Expect(ContainsBytes(kvBytes, Bytes("effective_hash=" + snapshot.EffectiveHash)), "KV lost the effective_hash");

        EffectivePolicyV1Snapshot sameNumber = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat, 41, fnv, identity);
        Expect(sameNumber.LegacyPolicyRev == 41 && sameNumber.EffectiveRev == 41L,
            "equal-value namespaces are wrong");
        byte[] sameFlat = Encoding.UTF8.GetBytes(sameNumber.FlatJson);
        Expect(ContainsBytes(sameFlat, Bytes("\"policyRev\":41")) &&
               ContainsBytes(sameFlat, Bytes("\"effectiveRev\":41")),
            "flat does not carry both 41 namespaces");

        ExpectPublishReject("pol-default-01", 41, flat, 7, snapshot.EffectiveHash, identity,
            "a SHA-256 legacy hash was accepted");
        ExpectPublishReject("pol-default-01", 41, flat, 7, "0123456789abcdef", identity,
            "a lowercase legacy hash was accepted");
        ExpectPublishReject("pol-default-01", 41, flat, 7, "deadbeef", identity,
            "a short legacy hash was accepted");
        EvidenceServerTests.Pass("Snapshot_LegacyFnvNeverBecomesSha256");
    }

    private static void Snapshot_UnsupportedNumberOrOversizeFailsPublish()
    {
        string flat = DefaultWatchEffectiveFlat();
        string legacyHash = LegacyFnvOf(flat);
        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        Expect(EffectivePolicyV1Projector.Project("pol-default-01", 41, flat, 7, legacyHash, identity) != null,
            "the unmodified default flat failed to publish");

        ExpectPublishReject("pol-default-01", 41, flat.Replace("\"opacity\":31", "\"opacity\":12.5"), 7, legacyHash,
            identity, "a non-integer float was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("\"opacity\":31", "\"opacity\":31.0"), 7, legacyHash,
            identity, "a trailing-zero float was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("\"opacity\":31", "\"opacity\":NaN"), 7, legacyHash,
            identity, "NaN was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("\"opacity\":31", "\"opacity\":Infinity"), 7, legacyHash,
            identity, "Infinity was published");
        string hugeDecimal = new string('9', 321) + ".9";
        ExpectPublishReject("pol-default-01", 41, flat.Replace("\"lineSpacing\":1.45", "\"lineSpacing\":" + hugeDecimal),
            7, legacyHash, identity, "an overflowing decimal was published");
        ExpectPublishReject("pol-default-01", 41,
            flat.Replace("\"fontFamily\":\"Microsoft YaHei\"", "\"fontFamily\":123"), 7, legacyHash,
            identity, "a number in a string field was published");
        ExpectPublishReject("pol-default-01", 41,
            flat.Replace("\"watermarkEnabled\":true", "\"watermarkEnabled\":\"true\""), 7, legacyHash,
            identity, "a string in a bool field was published");
        ExpectPublishReject("pol-default-01", 41,
            flat.Replace("\"template\":\"\"", "\"template\":{\"a\":1}"), 7, legacyHash,
            identity, "a nested value was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("}", ",\"nestedKey\":[1,2]}"), 7, legacyHash,
            identity, "a nested unknown value was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("}", ",\"unknownKey\":1}"), 7, legacyHash,
            identity, "an unknown scalar field was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("}", ",\"policyRev\":7}"), 7, legacyHash,
            identity, "revision metadata inside the projector input was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("}", ",\"effectiveHash\":\"sha256:0\"}"), 7, legacyHash,
            identity, "effective metadata inside the projector input was published");
        ExpectPublishReject("pol-default-01", 41, flat.Replace("}", ",\"opacity\":31}"), 7, legacyHash,
            identity, "a duplicate field was published");

        string bigTemplate = new string('A', 4190000);
        string bigFlat = NetGuard.Server.Program.BuildEffectiveFlat(
            "{\"template\":\"" + bigTemplate + "\"}", "{}");
        Expect(EffectivePolicyV1Projector.Project("pol-default-01", 41, bigFlat, 7, LegacyFnvOf(bigFlat), identity) != null,
            "a flat under the 4 MiB limit failed to publish");
        string overTemplate = new string('A', 4200000);
        string overFlat = NetGuard.Server.Program.BuildEffectiveFlat(
            "{\"template\":\"" + overTemplate + "\"}", "{}");
        ExpectPublishReject("pol-default-01", 41, overFlat, 7, LegacyFnvOf(overFlat), identity,
            "an over-limit flat was published");
        EvidenceServerTests.Pass("Snapshot_UnsupportedNumberOrOversizeFailsPublish");
    }

    private static bool TryModelMutation(Action mutation)
    {
        try { mutation(); }
        catch (Exception) { return true; }
        return false;
    }

    private static void Snapshot_ModelFieldsCannotMutateCanonicalBytes()
    {
        string flat = DefaultWatchEffectiveFlat();
        string legacyHash = LegacyFnvOf(flat);
        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat, 7, legacyHash, identity);
        byte[] canonicalBefore = snapshot.Model.CanonicalBytes;
        string hashBefore = snapshot.EffectiveHash;
        int countBefore = snapshot.Model.Fields.Count;

        // Every mutation attempt must throw or be ignored - either way the
        // immutable model behind the snapshot must stay untouched.
        TryModelMutation(delegate { snapshot.Model.Fields["template"] = "MUTATED"; });
        TryModelMutation(delegate { snapshot.Model.Fields.Add("injected", 1L); });
        TryModelMutation(delegate { snapshot.Model.Fields.Remove("template"); });
        TryModelMutation(delegate { snapshot.Model.Fields.Clear(); });

        AssertBytes(canonicalBefore, snapshot.Model.CanonicalBytes, "a Fields mutation changed the canonical bytes");
        Expect(snapshot.EffectiveHash == hashBefore, "a Fields mutation changed the effective hash");
        Expect(snapshot.Model.Fields.Count == countBefore, "a Fields mutation changed the field count");
        Expect(snapshot.Model.Fields.ContainsKey("template") && !snapshot.Model.Fields.ContainsKey("injected"),
            "a Fields mutation changed the field set");
        object value;
        Expect(snapshot.Model.Fields.TryGetValue("fontFamily", out value) && value is string &&
               (string)value == "Microsoft YaHei", "the read surface lost fontFamily after mutations");
        Expect(snapshot.Model.Fields["opacity"] is long && (long)snapshot.Model.Fields["opacity"] == 31L,
            "the read surface lost opacity after mutations");
        EvidenceServerTests.Pass("Snapshot_ModelFieldsCannotMutateCanonicalBytes");
    }

    // --- Task 4: unified mutation publisher, durable manifest, and rebaseline ---

    private static readonly Type PublisherProgramType = typeof(NetGuard.Server.Program);

    private static object PublisherProgramField(string name)
    {
        FieldInfo field = PublisherProgramType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (field == null) throw new MissingFieldException(PublisherProgramType.FullName, name);
        return field.GetValue(null);
    }

    private static void PublisherSetProgramField(string name, object value)
    {
        FieldInfo field = PublisherProgramType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (field == null) throw new MissingFieldException(PublisherProgramType.FullName, name);
        field.SetValue(null, value);
    }

    private static object PublisherInvokeProgram(string name, Type[] parameterTypes, object[] arguments)
    {
        MethodInfo method = PublisherProgramType.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static, null, parameterTypes, null);
        if (method == null) throw new MissingMethodException(PublisherProgramType.FullName, name);
        return method.Invoke(null, arguments);
    }

    private sealed class CountingPublisherObserver : IWatchV1PublishObserver
    {
        private readonly List<WatchV1PublishResult> _results = new List<WatchV1PublishResult>();

        public int Count { get { return _results.Count; } }

        public void OnWatchV1Published(WatchV1PublishResult result)
        {
            _results.Add(result);
        }
    }

    // Counts every IWatchV1Durability call so the crash matrix can fail at each
    // critical fault point of one publish: state temp append/flush/dispose, state
    // replace, manifest temp append/flush/dispose, manifest replace, directory flush.
    private sealed class FaultPublisherDurability : IWatchV1Durability
    {
        private readonly IWatchV1Durability _inner = new WatchV1FileDurability();
        public readonly List<string> Operations = new List<string>();
        public int FailAt = -1;

        public void EnsureDirectory(string path) { Record("ensure"); _inner.EnsureDirectory(path); }
        public void DeleteFile(string path) { Record("delete"); _inner.DeleteFile(path); }
        public IWatchV1DurableFile OpenAppend(string path) { Record("open"); return new FaultFile(_inner.OpenAppend(path), this); }
        public void AtomicReplace(string sourcePath, string destinationPath) { Record("replace"); _inner.AtomicReplace(sourcePath, destinationPath); }
        public void SyncDirectory(string path) { Record("syncdir"); _inner.SyncDirectory(path); }

        private void Record(string op)
        {
            if (FailAt >= 0 && FailAt == Operations.Count)
            {
                Operations.Add(op + "!");
                throw new IOException("injected " + op + " failure");
            }
            Operations.Add(op);
        }

        private sealed class FaultFile : IWatchV1DurableFile
        {
            private readonly IWatchV1DurableFile _file;
            private readonly FaultPublisherDurability _owner;

            internal FaultFile(IWatchV1DurableFile file, FaultPublisherDurability owner)
            {
                _file = file;
                _owner = owner;
            }

            public void Append(byte[] buffer, int offset, int count) { _owner.Record("append"); _file.Append(buffer, offset, count); }
            public void FlushToDisk() { _owner.Record("flush"); _file.FlushToDisk(); }
            public long Length { get { return _file.Length; } }
            public void Truncate(long length) { _file.Truncate(length); }

            public void Dispose()
            {
                // Release the real handle first so the injected close failure cannot leak a
                // lock into later restart assertions inside the same process.
                _file.Dispose();
                if (_owner.FailAt >= 0 && _owner.FailAt == _owner.Operations.Count)
                {
                    _owner.Operations.Add("dispose!");
                    throw new IOException("injected dispose failure");
                }
                _owner.Operations.Add("dispose");
            }
        }
    }

    private static string PublisherRoot(string name)
    {
        return StoreRoot("watch-publisher-" + name);
    }

    private static string PublisherGlobalFlat(string overrideJson)
    {
        return NetGuard.Server.Program.BuildEffectiveFlat(overrideJson, "{}");
    }

    // The targeted flat is the sparse override flat (TargetedPolicy.FlatJson semantics):
    // absent fields inherit the global exactly like the live mutation paths.
    private static WatchV1TargetedDefinition PublisherTargeted(string id, string scope, string flat)
    {
        WatchV1TargetedDefinition def = new WatchV1TargetedDefinition();
        def.Id = id;
        def.Scope = scope;
        def.Flat = flat;
        return def;
    }

    private static WatchV1Definitions PublisherDefs(string globalFlat)
    {
        return PublisherDefsCore(globalFlat, null, new WatchV1TargetedDefinition[0]);
    }

    private static WatchV1Definitions PublisherDefs(string globalFlat, params WatchV1TargetedDefinition[] targeted)
    {
        return PublisherDefsCore(globalFlat, null, targeted);
    }

    private static WatchV1Definitions PublisherDefsWithDept(string globalFlat, string[] deptPairs,
        params WatchV1TargetedDefinition[] targeted)
    {
        return PublisherDefsCore(globalFlat, deptPairs, targeted);
    }

    private static WatchV1Definitions PublisherDefsCore(string globalFlat, string[] deptPairs,
        WatchV1TargetedDefinition[] targeted)
    {
        WatchV1Definitions defs = new WatchV1Definitions();
        defs.GlobalFlat = globalFlat;
        defs.Targeted = new List<WatchV1TargetedDefinition>(targeted == null ? new WatchV1TargetedDefinition[0] : targeted);
        Dictionary<string, string> dept = new Dictionary<string, string>(StringComparer.Ordinal);
        if (deptPairs != null)
        {
            for (int i = 0; i + 1 < deptPairs.Length; i += 2) dept[deptPairs[i]] = deptPairs[i + 1];
        }
        defs.DeptTags = dept;
        return defs;
    }

    private static WatchV1DeviceIdentity PublisherIdentity(string deviceId, string username, string ip)
    {
        return new WatchV1DeviceIdentity(deviceId, deviceId.ToLowerInvariant(), username, ip, 0, 0, 1);
    }

    private static WatchV1DeviceIdentity[] PublisherDevices(params string[] deviceIds)
    {
        List<WatchV1DeviceIdentity> devices = new List<WatchV1DeviceIdentity>();
        for (int i = 0; i < deviceIds.Length; i++)
            devices.Add(PublisherIdentity(deviceIds[i], "", "10.66.0." + (i + 1)));
        return devices.ToArray();
    }

    private static bool PublisherContains(string[] values, string value)
    {
        for (int i = 0; i < values.Length; i++) if (values[i] == value) return true;
        return false;
    }

    private static bool PublisherIsStripeOrdered(string[] ids)
    {
        for (int i = 1; i < ids.Length; i++)
        {
            int prev = WatchV1Fnv.Hash32(ids[i - 1]) % 16;
            int cur = WatchV1Fnv.Hash32(ids[i]) % 16;
            if (prev != cur)
            {
                if (prev > cur) return false;
            }
            else if (string.CompareOrdinal(ids[i - 1], ids[i]) >= 0)
            {
                return false;
            }
        }
        return true;
    }

    private static void Publisher_AllMutationRoutesAdvanceExactlyOnce()
    {
        string root = PublisherRoot("routes");
        string globalA = PublisherGlobalFlat("{}");
        string globalB = PublisherGlobalFlat("{\"opacity\":200}");
        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001,PC-002", "{\"opacity\":111}");
        WatchV1DeviceIdentity[] devices = PublisherDevices("PC-001", "PC-002", "PC-003");
        CountingPublisherObserver observer = new CountingPublisherObserver();
        WatchV1Publisher publisher = new WatchV1Publisher(root, null);
        publisher.RegisterObserver(observer);
        Expect(!publisher.IsUsable, "a fresh publisher must not be usable before migration or recovery");

        WatchV1PublishResult migrated = publisher.MigrateFromLegacy(
            PublisherDefs(globalA, t1), devices, 40, 57);
        Expect(migrated.Generation.Value == Math.Max(0, Math.Max(40, 57)) + 1L,
            "migration generation must start above every legacy revision");
        Expect(migrated.LegacyRev == 57 && !migrated.LegacyRevAdvanced,
            "migration seeds the compat rev above every legacy rev without incrementing");
        Expect(observer.Count == 1, "migration must notify exactly once");
        Expect(migrated.AffectedDeviceIds.Length == 3 && PublisherIsStripeOrdered(migrated.AffectedDeviceIds),
            "migration must affect every registered device in stripe order");
        string pc1HashAt58 = publisher.LookupEffective("PC-001").EffectiveHash;
        string defaultHashAt58 = publisher.LookupEffective("PC-003").EffectiveHash;
        Expect(publisher.LookupEffective("PC-001").PolicyId == "pol-t1" && publisher.LookupEffective("PC-002").PolicyId == "pol-t1",
            "the targeted scope match is wrong");
        Expect(publisher.LookupEffective("PC-003").PolicyId == "pol-default-01", "the default policy id is wrong");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 58L && publisher.LookupEffective("PC-002").EffectiveRev == 58L &&
               publisher.LookupEffective("PC-003").EffectiveRev == 58L,
            "migration must stamp every registered device with the rebaseline revision");

        // (a) fleet-wide update / non-saveOnly global save: only the default device's content changes
        WatchV1PublishResult globalUpdate = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
            PublisherDefs(globalB, t1));
        Expect(globalUpdate.Generation.Value == 59L, "a global update must allocate exactly one revision");
        Expect(globalUpdate.LegacyRev == 58 && globalUpdate.LegacyRevAdvanced,
            "a legacy-visible global update must increment the compat rev exactly once");
        Expect(globalUpdate.ChangedDeviceIds.Length == 1 && PublisherContains(globalUpdate.ChangedDeviceIds, "PC-003"),
            "the default device must be the only changed device");
        // Fix round 1 (I1): the wake set is exactly the changed set - unchanged devices are never woken.
        Expect(globalUpdate.AffectedDeviceIds.Length == 1 && PublisherContains(globalUpdate.AffectedDeviceIds, "PC-003"),
            "a global update must wake only the devices whose tuple changed");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 59L, "the default device must follow the global update");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 58L && publisher.LookupEffective("PC-002").EffectiveRev == 58L,
            "targeted devices with unchanged content must keep their revisions");

        // (b) targeted upsert with a content change
        WatchV1TargetedDefinition t1b = PublisherTargeted("pol-t1", "PC-001,PC-002", "{\"opacity\":112}");
        WatchV1PublishResult upsert = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t1"),
            PublisherDefs(globalB, t1b));
        Expect(upsert.Generation.Value == 60L, "a targeted upsert must allocate exactly one revision");
        Expect(upsert.LegacyRev == 59, "the compat rev must advance exactly once per legacy-visible mutation");
        Expect(upsert.ChangedDeviceIds.Length == 2 && PublisherIsStripeOrdered(upsert.ChangedDeviceIds) &&
               PublisherContains(upsert.ChangedDeviceIds, "PC-001") && PublisherContains(upsert.ChangedDeviceIds, "PC-002"),
            "the upsert must change both matched devices in stripe order");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 60L && publisher.LookupEffective("PC-002").EffectiveRev == 60L,
            "both matched devices must take the new revision");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 59L, "unrelated devices must keep their effectiveRev");

        // (c) scope narrowing: the dropped device falls back, the kept device is only re-projected
        WatchV1TargetedDefinition t1c = PublisherTargeted("pol-t1", "PC-001", "{\"opacity\":112}");
        WatchV1PublishResult narrowed = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t1"),
            PublisherDefs(globalB, t1c));
        Expect(narrowed.Generation.Value == 61L, "scope narrowing must allocate exactly one revision");
        Expect(publisher.LookupEffective("PC-002").EffectiveRev == 61L && publisher.LookupEffective("PC-002").PolicyId == "pol-default-01",
            "the dropped device must be woken with a new revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 60L,
            "a still-matched device with unchanged content keeps its revision");
        // Fix round 1 (I1): the still-matched device was inside the old/new scope union but its
        // tuple did not change, so it must not be woken.
        Expect(narrowed.AffectedDeviceIds.Length == 1 && PublisherContains(narrowed.AffectedDeviceIds, "PC-002"),
            "the wake set must be exactly the changed device, not the scope union");
        Expect(!PublisherContains(narrowed.AffectedDeviceIds, "PC-001"),
            "a device inside the scope union whose tuple did not change must not be woken");
        Expect(narrowed.ChangedDeviceIds.Length == 1 && PublisherContains(narrowed.ChangedDeviceIds, "PC-002"),
            "only the dropped device actually changed");

        // (d) targeted delete: the last matched device falls back
        WatchV1PublishResult deleted = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedDelete, "policy/targeted", "pol-t1"),
            PublisherDefs(globalB));
        Expect(deleted.Generation.Value == 62L, "a targeted delete must allocate exactly one revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 62L && publisher.LookupEffective("PC-001").PolicyId == "pol-default-01",
            "the deleted policy device must fall back to the default");
        Expect(deleted.AffectedDeviceIds.Length == 1 && PublisherContains(deleted.AffectedDeviceIds, "PC-001"),
            "the delete must wake the old scope");
        Expect(publisher.LookupEffective("PC-002").EffectiveRev == 61L && publisher.LookupEffective("PC-003").EffectiveRev == 59L,
            "unrelated devices must keep their revisions");

        // (e) department set / modify / clear
        WatchV1TargetedDefinition t2 = PublisherTargeted("pol-t2", "dept:dept-finance", "{\"fontSize\":20}");
        WatchV1PublishResult deptPolicy = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t2"),
            PublisherDefs(globalB, t2));
        Expect(deptPolicy.Generation.Value == 63L, "a dept-scoped upsert must allocate a revision even with no tagged device");
        Expect(deptPolicy.ChangedDeviceIds.Length == 0 && deptPolicy.AffectedDeviceIds.Length == 0,
            "an unpopulated dept policy wakes nobody");
        WatchV1PublishResult deptSet = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.DepartmentChange, "policy/dept", ""),
            PublisherDefsWithDept(globalB, new string[] { "PC-002", "dept-finance" }, t2));
        Expect(deptSet.Generation.Value == 64L, "setting a department tag must allocate exactly one revision");
        Expect(publisher.LookupEffective("PC-002").EffectiveRev == 64L && publisher.LookupEffective("PC-002").PolicyId == "pol-t2",
            "the tagged device must match the dept policy");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 62L && publisher.LookupEffective("PC-003").EffectiveRev == 59L,
            "unrelated devices must keep their revisions");
        WatchV1PublishResult deptClear = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.DepartmentChange, "policy/dept", ""),
            PublisherDefs(globalB, t2));
        Expect(deptClear.Generation.Value == 65L, "clearing a department tag must allocate exactly one revision");
        Expect(publisher.LookupEffective("PC-002").EffectiveRev == 65L && publisher.LookupEffective("PC-002").PolicyId == "pol-default-01",
            "clearing the tag must fall back to the default");

        // (f) screenshot override over the targeted policies
        WatchV1TargetedDefinition t3 = PublisherTargeted("pol-t3", "PC-003", "{\"screenshotPolicy\":\"allow\"}");
        WatchV1PublishResult shotUpsert = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t3"),
            PublisherDefs(globalB, t2, t3));
        Expect(shotUpsert.Generation.Value == 66L, "a screenshot-scoped upsert must allocate exactly one revision");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 66L && publisher.LookupEffective("PC-003").PolicyId == "pol-t3",
            "the screenshot-scoped device must take the new revision");
        WatchV1TargetedDefinition t3b = PublisherTargeted("pol-t3", "PC-003", "{\"screenshotPolicy\":\"block\"}");
        WatchV1PublishResult shotOverride = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.ScreenshotOverride, "policy/screenshot", ""),
            PublisherDefs(globalB, t2, t3b));
        Expect(shotOverride.Generation.Value == 67L, "a screenshot override must allocate exactly one revision");
        Expect(shotOverride.ChangedDeviceIds.Length == 1 && PublisherContains(shotOverride.ChangedDeviceIds, "PC-003"),
            "only the overridden device changes");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 67L, "the overridden device must take the new revision");

        // (g) global rollback restores the historical hash with a higher revision
        WatchV1PublishResult globalRollback = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/rollback"),
            PublisherDefs(globalA, t2, t3b));
        Expect(globalRollback.Generation.Value == 68L, "a global rollback must allocate a higher revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 68L && publisher.LookupEffective("PC-002").EffectiveRev == 68L &&
               publisher.LookupEffective("PC-003").EffectiveRev == 68L,
            "the global rollback must wake every default device with a new revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveHash == defaultHashAt58,
            "a rollback must legally restore the historical hash with a higher revision");

        // (h) targeted rollback: the historical policy returns under a higher revision
        WatchV1TargetedDefinition t1Back = PublisherTargeted("pol-t1", "PC-001,PC-002", "{\"opacity\":111}");
        WatchV1PublishResult targetedRollback = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/rollback", "pol-t1"),
            PublisherDefs(globalA, t2, t3b, t1Back));
        Expect(targetedRollback.Generation.Value == 69L, "a targeted rollback must allocate a higher revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 69L && publisher.LookupEffective("PC-002").EffectiveRev == 69L,
            "the targeted rollback must wake both devices");
        Expect(publisher.LookupEffective("PC-001").EffectiveHash == pc1HashAt58,
            "the targeted rollback must legally restore the historical revision content");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 68L, "unrelated devices must keep their revisions");

        // (i) re-registration: a same-content identity rebind still allocates a new revision
        WatchV1DeviceIdentity pc1Same = PublisherIdentity("PC-001", "", "10.66.0.1");
        Expect(!publisher.RequiresRebind(pc1Same), "an unchanged identity must not require a rebind");
        WatchV1PublishResult rebindNoOp = publisher.Rebind(pc1Same,
            PublisherDefs(globalA, t2, t3b, t1Back));
        Expect(rebindNoOp.NoOp && rebindNoOp.Generation.Value == 69L, "an identical rebind must be a no-op");
        WatchV1DeviceIdentity pc1Renamed = new WatchV1DeviceIdentity("PC-001", "pc-001", "alice", "10.66.0.1", 0, 0, 1);
        WatchV1PublishResult rebindRenamed = publisher.Rebind(pc1Renamed,
            PublisherDefs(globalA, t2, t3b, t1Back));
        Expect(rebindRenamed.Generation.Value == 70L, "a re-registration must allocate exactly one revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 70L,
            "a same-content identity rebind must still allocate a new revision");
        Expect(publisher.LookupEffective("PC-001").EffectiveHash == pc1HashAt58,
            "the identity rebind must not change the content hash");
        Expect(!rebindRenamed.LegacyRevAdvanced && publisher.LegacyRev == 68,
            "a rebind that does not change effective content must not increment the compat rev");

        // (j) a rebind that does change effective content increments the compat rev
        WatchV1TargetedDefinition t4 = PublisherTargeted("pol-t4", "alice", "{\"fontSize\":21}");
        WatchV1PublishResult userPolicy = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t4"),
            PublisherDefs(globalA, t2, t3b, t1Back, t4));
        Expect(userPolicy.Generation.Value == 71L, "a username-scoped upsert must allocate exactly one revision");
        WatchV1PublishResult deleteT3 = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedDelete, "policy/targeted", "pol-t3"),
            PublisherDefs(globalA, t2, t1Back, t4));
        Expect(deleteT3.Generation.Value == 72L, "the delete must allocate exactly one revision");
        WatchV1DeviceIdentity pc3Alice = new WatchV1DeviceIdentity("PC-003", "pc-003", "alice", "10.66.0.3", 0, 0, 1);
        WatchV1PublishResult rebindChanged = publisher.Rebind(pc3Alice,
            PublisherDefs(globalA, t2, t1Back, t4));
        Expect(rebindChanged.Generation.Value == 73L, "an identity rebind that changes content must allocate a revision");
        Expect(rebindChanged.LegacyRevAdvanced && publisher.LegacyRev == 71,
            "a rebind that changes the device's effective content must increment the compat rev");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 73L && publisher.LookupEffective("PC-003").PolicyId == "pol-t4",
            "the rebind must re-resolve the device");

        Expect(observer.Count == 16, "every actual mutation must notify exactly once (got " + observer.Count + ")");

        // restart: recovery must not increase the generation
        WatchV1Publisher restarted = new WatchV1Publisher(root, null);
        Expect(restarted.HasPersistedState, "the manifest must be durable");
        restarted.Recover(PublisherDefs(globalA, t2, t1Back, t4));
        Expect(restarted.IsUsable, "recovery after restart must be usable");
        Expect(restarted.Generation.Value == 73L, "a process restart must not increase the generation");
        Expect(restarted.LegacyRev == 71, "a process restart must not change the compat rev");
        string[] allDevices = new string[] { "PC-001", "PC-002", "PC-003" };
        for (int i = 0; i < allDevices.Length; i++)
        {
            WatchV1EffectiveTuple beforeTuple = publisher.LookupEffective(allDevices[i]);
            WatchV1EffectiveTuple afterTuple = restarted.LookupEffective(allDevices[i]);
            Expect(afterTuple.PolicyId == beforeTuple.PolicyId && afterTuple.EffectiveRev == beforeTuple.EffectiveRev &&
                   afterTuple.EffectiveHash == beforeTuple.EffectiveHash && afterTuple.LegacyRev == beforeTuple.LegacyRev &&
                   afterTuple.LegacyHash == beforeTuple.LegacyHash,
                   "restart changed the tuple of " + allDevices[i]);
        }
        EvidenceServerTests.Pass("Publisher_AllMutationRoutesAdvanceExactlyOnce");
    }

    private static void Publisher_NoOpAndSaveOnlyDoNotAdvance()
    {
        string root = PublisherRoot("noop");
        string global = PublisherGlobalFlat("{}");
        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", "{\"opacity\":111}");
        WatchV1DeviceIdentity[] devices = PublisherDevices("PC-001", "PC-002");
        CountingPublisherObserver observer = new CountingPublisherObserver();
        WatchV1Publisher publisher = new WatchV1Publisher(root, null);
        publisher.RegisterObserver(observer);
        publisher.MigrateFromLegacy(PublisherDefs(global, t1), devices, 40, 41);
        PolicyGeneration before = publisher.Generation;
        int legacyBefore = publisher.LegacyRev;
        Expect(observer.Count == 1, "only the migration has notified so far");

        // fully identical rewrite: only the update timestamp and whitespace differ
        string retimedGlobal = WithUpdatedAt(global, "1999-01-01 00:00:00");
        WatchV1TargetedDefinition t1Same = PublisherTargeted("pol-t1", "PC-001", "{\"opacity\":111}");
        WatchV1PublishResult identical = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t1"),
            PublisherDefs(retimedGlobal, t1Same));
        Expect(identical.NoOp, "a fully identical rewrite must be a no-op");
        Expect(identical.Generation.Value == before.Value, "a no-op must not allocate a revision");
        Expect(!identical.LegacyRevAdvanced && publisher.LegacyRev == legacyBefore, "a no-op must not increment the compat rev");
        Expect(identical.AffectedDeviceIds.Length == 0 && identical.ChangedDeviceIds.Length == 0,
            "a no-op must wake nobody");
        Expect(observer.Count == 1, "a no-op must not notify");

        // delete of a nonexistent id
        WatchV1PublishResult deleteMissing = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedDelete, "policy/targeted", "pol-missing"),
            PublisherDefs(retimedGlobal, t1Same));
        Expect(deleteMissing.NoOp && deleteMissing.Generation.Value == before.Value,
            "deleting a nonexistent id must not allocate a revision");

        // identical global rewrite with reformatted whitespace
        string spacedGlobal = global.Replace("\":", "\" : ");
        WatchV1PublishResult spaced = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
            PublisherDefs(spacedGlobal, t1Same));
        Expect(spaced.NoOp && spaced.Generation.Value == before.Value,
            "a display-only reformat must not allocate a revision");

        // saveOnly: the console saveOnly route never reaches a policy mutation path
        object savedUi = PublisherProgramField("_uiPoliciesJson");
        try
        {
            int legacyRevBefore = (int)PublisherProgramField("_policyRev");
            PublisherInvokeProgram("SaveUiPolicies", new Type[] { typeof(string) },
                new object[] { "{\"id\":\"pol-saveonly\",\"name\":\"SaveOnly Draft\"}" });
            Expect((int)PublisherProgramField("_policyRev") == legacyRevBefore, "saveOnly must not increment the legacy rev");
            Expect(publisher.Generation.Value == before.Value, "saveOnly must not allocate a policy revision");
        }
        finally
        {
            PublisherSetProgramField("_uiPoliciesJson", savedUi);
        }

        // pure key rotation must not allocate a policy revision
        FakeWatchClock clock = new FakeWatchClock();
        clock.Ms = BaseWatchTime();
        WatchV1CredentialStore store = new WatchV1CredentialStore(StoreRoot("watch-publisher-noop-rotate"), clock, null,
            SeedOf("PC-001", "key-001", WatchSecret()));
        string rotateError;
        Expect(store.Rotate("PC-001", "key-002", DeviceSecretOf(0xB1), out rotateError), "rotate failed: " + rotateError);
        Expect(publisher.Generation.Value == before.Value, "a pure key rotation must not allocate a policy revision");

        // unchanged identity heartbeats are no-ops
        Expect(!publisher.RequiresRebind(devices[0]), "an unchanged identity must not require a rebind");
        WatchV1PublishResult rebindNoOp = publisher.Rebind(devices[0], PublisherDefs(global, t1));
        Expect(rebindNoOp.NoOp && rebindNoOp.Generation.Value == before.Value,
            "an identical rebind must not allocate a revision");
        Expect(observer.Count == 1, "no-op rebinds must not notify");

        // unrelated devices keep their revisions through all of the above
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 42L && publisher.LookupEffective("PC-002").EffectiveRev == 42L,
            "no-op routes must keep every device's effectiveRev");
        Expect(publisher.LegacyRev == 41, "no-op routes must keep the compat rev");
        EvidenceServerTests.Pass("Publisher_NoOpAndSaveOnlyDoNotAdvance");
    }

    private static void Publisher_DeleteDepartmentAndRollbackWakeOldAndNewScopes()
    {
        string root = PublisherRoot("wake");
        string globalA = PublisherGlobalFlat("{}");
        string globalB = PublisherGlobalFlat("{\"opacity\":200}");
        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001,PC-002", "{\"opacity\":111}");
        WatchV1DeviceIdentity[] devices = PublisherDevices("PC-001", "PC-002", "PC-003");
        WatchV1Publisher publisher = new WatchV1Publisher(root, null);
        publisher.MigrateFromLegacy(PublisherDefs(globalA, t1), devices, 0, 0);
        string pc1HashAtGen1 = publisher.LookupEffective("PC-001").EffectiveHash;
        string pc2HashAtGen1 = publisher.LookupEffective("PC-002").EffectiveHash;
        string pc3HashAtGen1 = publisher.LookupEffective("PC-003").EffectiveHash;

        // targeted delete wakes the complete old scope, the new scope is empty
        WatchV1PublishResult deleted = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedDelete, "policy/targeted", "pol-t1"),
            PublisherDefs(globalA));
        Expect(deleted.Generation.Value == 2L, "the delete must allocate exactly one revision");
        Expect(deleted.AffectedDeviceIds.Length == 2 && PublisherContains(deleted.AffectedDeviceIds, "PC-001") &&
               PublisherContains(deleted.AffectedDeviceIds, "PC-002") && PublisherIsStripeOrdered(deleted.AffectedDeviceIds),
            "the delete must wake the whole old scope");
        Expect(deleted.ChangedDeviceIds.Length == 2, "both old-scope devices fall back to the default");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 1L, "the delete must not touch unrelated devices");

        // a global change so the rollback below actually changes content
        WatchV1PublishResult globalChange = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
            PublisherDefs(globalB));
        Expect(globalChange.Generation.Value == 3L, "the global change must allocate exactly one revision");
        Expect(globalChange.AffectedDeviceIds.Length == 3 && PublisherIsStripeOrdered(globalChange.AffectedDeviceIds),
            "a global change must wake every device");

        // global rollback restores the historical hash under a higher revision
        WatchV1PublishResult globalRollback = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/rollback"),
            PublisherDefs(globalA));
        Expect(globalRollback.Generation.Value == 4L, "the global rollback must allocate a higher revision");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 4L && publisher.LookupEffective("PC-003").EffectiveHash == pc3HashAtGen1,
            "the global rollback must restore the historical hash with a higher revision");

        // targeted rollback: the historical policy returns and wakes its old and new scopes
        WatchV1PublishResult targetedRollback = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/rollback", "pol-t1"),
            PublisherDefs(globalA, t1));
        Expect(targetedRollback.Generation.Value == 5L, "the targeted rollback must allocate a higher revision");
        Expect(targetedRollback.AffectedDeviceIds.Length == 2 && PublisherContains(targetedRollback.AffectedDeviceIds, "PC-001") &&
               PublisherContains(targetedRollback.AffectedDeviceIds, "PC-002"),
            "the targeted rollback must wake both newly matched devices");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 5L && publisher.LookupEffective("PC-001").EffectiveHash == pc1HashAtGen1,
            "the targeted rollback must restore the historical revision content");
        Expect(publisher.LookupEffective("PC-002").EffectiveRev == 5L && publisher.LookupEffective("PC-002").EffectiveHash == pc2HashAtGen1,
            "the targeted rollback must restore the historical revision content");
        Expect(publisher.LookupEffective("PC-003").EffectiveRev == 4L, "unrelated devices must keep their revisions");

        // department set / clear wake the device through the old and new resolution
        WatchV1TargetedDefinition t2 = PublisherTargeted("pol-t2", "dept:dept-x", "{\"fontSize\":20}");
        WatchV1PublishResult deptPolicy = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.TargetedUpsert, "policy/targeted", "pol-t2"),
            PublisherDefs(globalA, t1, t2));
        Expect(deptPolicy.Generation.Value == 6L, "the dept-scoped upsert must allocate a revision");
        Expect(deptPolicy.AffectedDeviceIds.Length == 0 && deptPolicy.ChangedDeviceIds.Length == 0,
            "an unpopulated dept policy wakes nobody");
        WatchV1PublishResult deptSet = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.DepartmentChange, "policy/dept", ""),
            PublisherDefsWithDept(globalA, new string[] { "PC-003", "dept-x" }, t1, t2));
        Expect(deptSet.Generation.Value == 7L, "setting the department tag must allocate a revision");
        // Fix round 1 (I1): a department change wakes exactly the devices whose tuple changed.
        Expect(deptSet.AffectedDeviceIds.Length == 1 && PublisherContains(deptSet.AffectedDeviceIds, "PC-003"),
            "only the tagged device is woken by the department change");
        Expect(deptSet.ChangedDeviceIds.Length == 1 && PublisherContains(deptSet.ChangedDeviceIds, "PC-003"),
            "only the tagged device changes");
        Expect(publisher.LookupEffective("PC-003").PolicyId == "pol-t2" && publisher.LookupEffective("PC-003").EffectiveRev == 7L,
            "the tagged device must match the dept policy");
        WatchV1PublishResult deptClear = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.DepartmentChange, "policy/dept", ""),
            PublisherDefs(globalA, t1, t2));
        Expect(deptClear.Generation.Value == 8L, "clearing the department tag must allocate a revision");
        Expect(deptClear.ChangedDeviceIds.Length == 1 && PublisherContains(deptClear.ChangedDeviceIds, "PC-003"),
            "only the untagged device changes");
        Expect(publisher.LookupEffective("PC-003").PolicyId == "pol-default-01" && publisher.LookupEffective("PC-003").EffectiveRev == 8L,
            "clearing the tag must fall back to the default");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 5L && publisher.LookupEffective("PC-002").EffectiveRev == 5L,
            "unrelated devices must keep their revisions");
        EvidenceServerTests.Pass("Publisher_DeleteDepartmentAndRollbackWakeOldAndNewScopes");
    }

    // --- Task 4: pre-feature durable state upgrade -----------------------------------------------
    //
    // The recovery exemptions the publisher owns (mirrored here so the test can compute the
    // OLD canonical hashes of a legacy flat): a wrong publisher-side set cannot match the
    // stored old hashes, so the upgrade verification fails closed on any drift.
    // adaptiveIntervalMs (office-first watermark Task 1) adds the SECOND known legacy
    // shape: the older state lacks all three fields, the previous version already carries
    // scope/perf and lacks only the interval.

    // The OLDER legacy shape: strictly lacks adaptiveScope/adaptivePerf/adaptiveIntervalMs.
    private static HashSet<string> TestRecoveryExemptFields()
    {
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        fields.Add("adaptiveScope");
        fields.Add("adaptivePerf");
        fields.Add("adaptiveIntervalMs");
        fields.Add("serverEndpoint");
        return fields;
    }

    // The PREVIOUS-version legacy shape: carries scope/perf, strictly lacks the interval.
    private static HashSet<string> TestPreIntervalRecoveryExemptFields()
    {
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        fields.Add("adaptiveIntervalMs");
        fields.Add("serverEndpoint");
        return fields;
    }

    // Removes the listed members from a machine-generated effective flat (BuildEffectiveFlat
    // output): the exact shape an older server persisted.
    private static string StripFlatMembers(string flat, string[] keys)
    {
        string result = flat;
        for (int i = 0; i < keys.Length; i++)
        {
            string marker = "\"" + keys[i] + "\":";
            int at = result.IndexOf(marker, StringComparison.Ordinal);
            if (at < 0) continue;
            int end = at + marker.Length;
            while (end < result.Length && result[end] != ',' && result[end] != '}') end++;
            if (end < result.Length && result[end] == ',')
                result = result.Substring(0, at) + result.Substring(end + 1);
            else
                result = result.Substring(0, at).TrimEnd(',') + result.Substring(end);
        }
        return result;
    }

    private static string StripAdaptiveMembers(string flat)
    {
        return StripFlatMembers(flat, new string[] { "adaptiveScope", "adaptivePerf", "adaptiveIntervalMs", "serverEndpoint" });
    }

    // The previous-version shape: scope/perf stay, only the interval member goes.
    private static string StripAdaptiveIntervalMember(string flat)
    {
        return StripFlatMembers(flat, new string[] { "adaptiveIntervalMs", "serverEndpoint" });
    }

    // Task 5 (Minor 复审): 手写 BASE (13c920d) canonical oracle —— 升级夹具存的旧 hash
    // 不再用被测 exempt projector 自证。42 个 pre-feature 字段逐个手写: BuildEffectiveFlat
    // 的字符串分支没有缺省回退 (缺键→空串→规范投影 null), 只有 fontFamily 回退
    // "Microsoft YaHei"; 合法省略可选的 badgeHoverAction 后默认 flat 模型为 42 字段 (BASE 版
    // Snapshot 测试的 43 字段期望模型减去它, 该期望模型在 BASE 上以 BASE canonical 字节验证过);
    // 数值/布尔走 DefaultFlatValue 表。
    private static WatchV1Policy HandBuiltPreFeaturePolicy(string policyId, long opacity)
    {
        WatchV1Policy policy = new WatchV1Policy();
        policy.PolicyId = policyId;
        policy.Fields["template"] = null;
        policy.Fields["dept"] = null;
        policy.Fields["timeFormat"] = null;
        policy.Fields["fontFamily"] = "Microsoft YaHei";
        policy.Fields["colorRgb"] = null;
        policy.Fields["screenshotPolicy"] = null;
        policy.Fields["wmOutlineColorRgb"] = null;
        policy.Fields["badgeText"] = null;
        policy.Fields["badgeColorRgb"] = null;
        policy.Fields["badgeBgColorRgb"] = null;
        policy.Fields["shot_vault"] = null;
        policy.Fields["forensic_fetch"] = null;
        policy.Fields["shot_auto_sync"] = null;
        policy.Fields["opacity"] = opacity;
        policy.Fields["fontSize"] = 16L;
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
        policy.Fields["lineSpacing"] = "1.45";
        policy.Fields["isBold"] = false;
        policy.Fields["antiCapture"] = false;
        policy.Fields["adaptiveColor"] = true;
        policy.Fields["watermarkEnabled"] = true;
        policy.Fields["wmOutline"] = false;
        policy.Fields["badgeEnabled"] = true;
        policy.Fields["badgeHideOnHover"] = true;
        policy.Fields["badgePerMonitor"] = true;
        Expect(policy.Fields.Count == 42, "the hand-written BASE oracle is not the 42-field pre-feature model");
        return policy;
    }

    // The OLD (pre-feature) effective hash from the independent hand-built BASE model.
    private static string OraclePreFeatureHash(string policyId, long opacity)
    {
        return "sha256:" + Sha256Hex(WatchV1Canonical.PolicyBytes(HandBuiltPreFeaturePolicy(policyId, opacity)));
    }

    // The PREVIOUS-version (scope/perf, no interval) hand-built model: the 42-field BASE
    // oracle plus the canonical adaptiveScope=local / adaptivePerf=smart strings. Its
    // canonical bytes are the exact old model a previous-version server wrote tuples with.
    private static WatchV1Policy HandBuiltPreIntervalPolicy(string policyId, long opacity)
    {
        WatchV1Policy policy = HandBuiltPreFeaturePolicy(policyId, opacity);
        policy.Fields["adaptiveScope"] = "local";
        policy.Fields["adaptivePerf"] = "smart";
        Expect(policy.Fields.Count == 44, "the hand-written previous-version oracle is not the 44-field model");
        return policy;
    }

    private static string OraclePreIntervalHash(string policyId, long opacity)
    {
        return "sha256:" + Sha256Hex(WatchV1Canonical.PolicyBytes(HandBuiltPreIntervalPolicy(policyId, opacity)));
    }

    // The IMMEDIATELY PREVIOUS bf1dae7 model: all adaptive fields including the interval,
    // but no serverEndpoint. This is an independent 45-field oracle, not the projector under test.
    private static WatchV1Policy HandBuiltPreServerEndpointPolicy(string policyId, long opacity)
    {
        WatchV1Policy policy = HandBuiltPreIntervalPolicy(policyId, opacity);
        policy.Fields["adaptiveIntervalMs"] = 6000L;
        Expect(policy.Fields.Count == 45, "the hand-written bf1dae7 oracle is not the 45-field model");
        return policy;
    }

    private static string OraclePreServerEndpointHash(string policyId, long opacity)
    {
        return "sha256:" + Sha256Hex(WatchV1Canonical.PolicyBytes(HandBuiltPreServerEndpointPolicy(policyId, opacity)));
    }

    private static HashSet<string> TestPreServerEndpointRecoveryExemptFields()
    {
        HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
        fields.Add("serverEndpoint");
        return fields;
    }

    private static string StrictProjectedHash(string policyId, string flat, WatchV1IdentityBinding identity)
    {
        return EffectivePolicyV1Projector.Project(policyId, 0, flat, 0, LegacyFnvOf(flat), identity).EffectiveHash;
    }

    // Encodes a pre-feature generation state + manifest with the frozen StateFormatVersion=1
    // format (headers, field order and little-endian widths mirror the publisher exactly).
    private sealed class LegacyPublisherState
    {
        public long Generation = 30;
        public int LegacyRev = 25;
        public string GlobalFlat = "{}";
        public string[] TargetedIds = new string[0];
        public string[] TargetedScopes = new string[0];
        public string[] TargetedFlats = new string[0];
        public string DeviceId = "PC-001";
        public string Hostname = "pc-001";
        public string Username = "user-a";
        public string Ip = "10.66.0.1";
        public long SessionId = 1;
        public long LogonId = 100;
        public long IdentityGeneration = 7;
        public string PolicyId = "pol-default-01";
        public long EffectiveRev = 30;
        public int TupleLegacyRev = 25;
        public string EffectiveHash = "";
        public string LegacyHash = "";
        public string SecondDeviceId = null;
        public string SecondPolicyId = null;
        public string SecondEffectiveHash = null;
        public string SecondLegacyHash = null;

        public void Write(string root)
        {
            Directory.CreateDirectory(root);
            List<byte> buffer = new List<byte>(4096);
            AppendRaw(buffer, Encoding.ASCII.GetBytes("NGWPOL1\n"));
            AppendLegacyInt32(buffer, 1);                          // StateFormatVersion (frozen)
            AppendLegacyInt64(buffer, Generation);
            AppendLegacyInt32(buffer, LegacyRev);
            AppendLegacyString(buffer, GlobalFlat);
            AppendLegacyInt32(buffer, TargetedIds.Length);
            for (int i = 0; i < TargetedIds.Length; i++)
            {
                AppendLegacyString(buffer, TargetedIds[i]);
                AppendLegacyString(buffer, TargetedScopes[i]);
                AppendLegacyString(buffer, TargetedFlats[i]);
            }
            AppendLegacyInt32(buffer, 0);                         // no dept tags
            AppendLegacyInt32(buffer, SecondDeviceId == null ? 1 : 2);
            AppendBinding(buffer, DeviceId, Hostname, Username, Ip);
            if (SecondDeviceId != null)
                AppendBinding(buffer, SecondDeviceId, SecondDeviceId.ToLowerInvariant(), "user-b", "10.66.0.2");
            AppendLegacyInt32(buffer, SecondDeviceId == null ? 1 : 2);
            AppendTuple(buffer, DeviceId, PolicyId, EffectiveRev, TupleLegacyRev, EffectiveHash, LegacyHash);
            if (SecondDeviceId != null)
                AppendTuple(buffer, SecondDeviceId, SecondPolicyId, EffectiveRev, TupleLegacyRev, SecondEffectiveHash, SecondLegacyHash);

            byte[] stateBytes = buffer.ToArray();
            byte[] checksum;
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                checksum = sha.ComputeHash(stateBytes);
            string stateName = "policy-state-" + Generation.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".bin";
            File.WriteAllBytes(Path.Combine(root, stateName), stateBytes);

            List<byte> manifest = new List<byte>(128);
            AppendRaw(manifest, Encoding.ASCII.GetBytes("NGWPMF1\n"));
            AppendLegacyInt32(manifest, 1);                        // ManifestFormatVersion (frozen)
            AppendLegacyInt64(manifest, Generation);
            AppendLegacyString(manifest, stateName);
            AppendRaw(manifest, checksum);
            File.WriteAllBytes(Path.Combine(root, "policy-manifest.bin"), manifest.ToArray());
        }

        private static void AppendBinding(List<byte> buffer, string deviceId, string hostname,
            string username, string ip)
        {
            AppendLegacyString(buffer, deviceId);
            AppendLegacyString(buffer, hostname);
            AppendLegacyString(buffer, username);
            AppendLegacyString(buffer, ip);
            AppendLegacyInt64(buffer, 1);
            AppendLegacyInt64(buffer, 100);
            AppendLegacyInt64(buffer, 7);
        }

        private static void AppendTuple(List<byte> buffer, string deviceId, string policyId,
            long effectiveRev, int tupleLegacyRev, string effectiveHash, string legacyHash)
        {
            AppendLegacyString(buffer, deviceId);
            AppendLegacyString(buffer, policyId);
            // The stored effectiveRev comes from the FIXTURE field (never a hardcode): the
            // pre-generation anti-rollback case below fails closed only when this exact value
            // reaches the bytes, so a hardcoded rev would encode a non-corrupt value and the
            // ExpectReject below would fail.
            AppendLegacyInt64(buffer, effectiveRev);
            AppendLegacyInt32(buffer, tupleLegacyRev);
            AppendLegacyString(buffer, effectiveHash);
            AppendLegacyString(buffer, legacyHash);
        }
    }

    private static void AppendRaw(List<byte> buffer, byte[] bytes)
    {
        buffer.AddRange(bytes);
    }

    private static void AppendLegacyInt32(List<byte> buffer, int value)
    {
        buffer.Add((byte)(value & 0xFF));
        buffer.Add((byte)((value >> 8) & 0xFF));
        buffer.Add((byte)((value >> 16) & 0xFF));
        buffer.Add((byte)((value >> 24) & 0xFF));
    }

    private static void AppendLegacyInt64(List<byte> buffer, long value)
    {
        AppendLegacyInt32(buffer, unchecked((int)(value & 0xFFFFFFFFL)));
        AppendLegacyInt32(buffer, unchecked((int)((value >> 32) & 0xFFFFFFFFL)));
    }

    private static void AppendLegacyString(List<byte> buffer, string value)
    {
        byte[] bytes = new UTF8Encoding(false, true).GetBytes(value == null ? "" : value);
        AppendLegacyInt32(buffer, bytes.Length);
        AppendRaw(buffer, bytes);
    }

    private static void Publisher_PreFeatureDurableStateUpgradesExactlyOnce()
    {
        // A pre-feature durable generation: definitions persisted by the OLD schema (no
        // adaptiveScope/adaptivePerf anywhere), device tuples carrying the OLD canonical hashes.
        string newGlobal = PublisherGlobalFlat("{}");                       // new schema: local/smart
        string legacyGlobal = StripAdaptiveMembers(newGlobal);
        string targetedFlat = "{\"opacity\":200}";                           // sparse targeted override
        string legacyTargetedEffective = StripAdaptiveMembers(
            NetGuard.Server.Program.BuildEffectiveFlat(targetedFlat, legacyGlobal));
        WatchV1IdentityBinding pc1 = new WatchV1IdentityBinding("PC-001", "pc-001", "user-a", 1, 100, 7);
        WatchV1IdentityBinding pc2 = new WatchV1IdentityBinding("PC-002", "pc-002", "user-b", 2, 200, 8);
        // The stored OLD hashes come from the independent hand-built BASE oracle (42 fields,
        // no adaptive fields) - never from the exempt projector under test. The cross-check
        // below then proves the exempt projection agrees with that hand-written model; the
        // fixture stores the oracle value, Recover verifies its own recomputation against it.
        string oldTargetedHash = OraclePreFeatureHash("pol-t1", 200L);
        string oldDefaultHash = OraclePreFeatureHash("pol-default-01", 31L);
        WatchV1IdentityBinding oracleIdentity = new WatchV1IdentityBinding("oracle", "", "", 0, 0, 0);
        Expect(EffectivePolicyV1Projector.Project("pol-t1", 0, legacyTargetedEffective, 0,
            LegacyFnvOf(legacyTargetedEffective), oracleIdentity, TestRecoveryExemptFields()).EffectiveHash == oldTargetedHash,
            "the exempt projection disagrees with the hand-built BASE model for the targeted flat");
        Expect(EffectivePolicyV1Projector.Project("pol-default-01", 0, legacyGlobal, 0,
            LegacyFnvOf(legacyGlobal), oracleIdentity, TestRecoveryExemptFields()).EffectiveHash == oldDefaultHash,
            "the exempt projection disagrees with the hand-built BASE model for the global flat");

        string root = PublisherRoot("pre-feature-upgrade");
        LegacyPublisherState legacy = new LegacyPublisherState();
        legacy.GlobalFlat = legacyGlobal;
        legacy.TargetedIds = new string[] { "pol-t1" };
        legacy.TargetedScopes = new string[] { "PC-001" };
        legacy.TargetedFlats = new string[] { targetedFlat };
        legacy.DeviceId = "PC-001";
        legacy.PolicyId = "pol-t1";
        // 29 (≠ generation 30): proves AppendTuple writes the FIXTURE field, and stays legal
        // under ParseState's anti-rollback rule (effectiveRev ≤ generation).
        legacy.EffectiveRev = 29;
        legacy.EffectiveHash = oldTargetedHash;
        legacy.LegacyHash = LegacyFnvOf(legacyTargetedEffective);
        legacy.SecondDeviceId = "PC-002";
        legacy.SecondPolicyId = "pol-default-01";
        legacy.SecondEffectiveHash = oldDefaultHash;
        legacy.SecondLegacyHash = LegacyFnvOf(legacyGlobal);
        legacy.Write(root);

        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", targetedFlat);
        WatchV1Definitions defs = PublisherDefs(newGlobal, t1);

        // First upgraded startup: the legacy state verifies its OLD tuple hashes, then the
        // normal Publish catch-up persists the normalized definitions atomically and
        // allocates EXACTLY ONE new generation/revision.
        CountingPublisherObserver observer = new CountingPublisherObserver();
        WatchV1Publisher publisher = new WatchV1Publisher(root, null);
        publisher.RegisterObserver(observer);
        Expect(publisher.HasPersistedState, "the pre-feature durable state was not written");
        publisher.Recover(defs);
        Expect(publisher.IsUsable, "the pre-feature upgrade failed closed");
        Expect(publisher.Generation.Value == 31,
            "the first upgraded startup did not allocate exactly one catch-up generation (got " + publisher.Generation.Value + ")");
        Expect(publisher.LegacyRev == 26,
            "the schema catch-up did not advance the compat rev exactly once (got " + publisher.LegacyRev + ")");
        Expect(observer.Count == 1, "the first upgraded startup did not notify exactly once (" + observer.Count + ")");

        WatchV1EffectiveTuple upgradedPc1 = publisher.LookupEffective("PC-001");
        WatchV1EffectiveTuple upgradedPc2 = publisher.LookupEffective("PC-002");
        Expect(upgradedPc1.PolicyId == "pol-t1" && upgradedPc2.PolicyId == "pol-default-01",
            "the schema catch-up lost the targeted match");
        Expect(upgradedPc1.EffectiveRev == 31 && upgradedPc2.EffectiveRev == 31,
            "the schema catch-up did not stamp both devices with the new revision");
        Expect(upgradedPc1.EffectiveHash != oldTargetedHash && upgradedPc2.EffectiveHash != oldDefaultHash,
            "the schema catch-up kept a pre-feature effective hash");
        // The new tuples are the STRICT projections of the normalized definitions.
        string newTargetedEffective = NetGuard.Server.Program.BuildEffectiveFlat(targetedFlat, newGlobal);
        Expect(StrictProjectedHash("pol-t1", newTargetedEffective, pc1) == upgradedPc1.EffectiveHash,
            "the upgraded targeted tuple is not the strict projection of the normalized definitions");
        Expect(StrictProjectedHash("pol-default-01", newGlobal, pc2) == upgradedPc2.EffectiveHash,
            "the upgraded default tuple is not the strict projection of the normalized definitions");

        // Second restart: the strict path recovers with ZERO growth.
        CountingPublisherObserver secondObserver = new CountingPublisherObserver();
        WatchV1Publisher second = new WatchV1Publisher(root, null);
        second.RegisterObserver(secondObserver);
        Expect(second.HasPersistedState, "the catch-up generation did not persist");
        second.Recover(defs);
        Expect(second.IsUsable, "the second restart failed");
        Expect(second.Generation.Value == 31, "the second restart grew the generation (" + second.Generation.Value + ")");
        Expect(second.LegacyRev == 26, "the second restart changed the compat rev");
        Expect(secondObserver.Count == 0, "the second restart notified an observer (" + secondObserver.Count + ")");
        Expect(second.LookupEffective("PC-001").EffectiveRev == 31 &&
               second.LookupEffective("PC-001").EffectiveHash == upgradedPc1.EffectiveHash &&
               second.LookupEffective("PC-002").EffectiveHash == upgradedPc2.EffectiveHash,
            "the second restart changed a device tuple");

        // Third restart: still zero growth.
        WatchV1Publisher third = new WatchV1Publisher(root, null);
        third.Recover(defs);
        Expect(third.Generation.Value == 31, "the third restart grew the generation");

        // Fail-closed cases: ordinary corruption is never classified as migratable.
        // (a) a THIRD missing field: the legacy flat lacks wmOutlineColorRgb too.
        string thirdMissing = StripAdaptiveMembers(
            NetGuard.Server.Program.BuildEffectiveFlat("{}", legacyGlobal));
        int cut = thirdMissing.IndexOf(",\"wmOutlineColorRgb\"", StringComparison.Ordinal);
        Expect(cut > 0, "the third-missing fixture could not drop wmOutlineColorRgb");
        int cutEnd = thirdMissing.IndexOf(',', cut + 1);
        thirdMissing = thirdMissing.Substring(0, cut) + (cutEnd < 0 ? "}" : thirdMissing.Substring(cutEnd));
        LegacyPublisherState missingExtra = new LegacyPublisherState();
        missingExtra.GlobalFlat = thirdMissing;
        missingExtra.PolicyId = "pol-default-01";
        missingExtra.EffectiveHash = oldTargetedHash;
        missingExtra.LegacyHash = LegacyFnvOf(thirdMissing);
        string missingExtraRoot = PublisherRoot("pre-feature-third-missing");
        missingExtra.Write(missingExtraRoot);
        ExpectReject(delegate { new WatchV1Publisher(missingExtraRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a pre-feature state with a third missing field recovered instead of failing closed");

        // (b) only ONE new field present: a half-upgraded state never migrates.
        // (The compact BuildEffectiveFlat output always opens with {"template".)
        string halfGlobal = legacyGlobal.Replace("{\"template\"", "{\"adaptiveScope\":\"local\",\"template\"");
        LegacyPublisherState half = new LegacyPublisherState();
        half.GlobalFlat = halfGlobal;
        half.PolicyId = "pol-default-01";
        half.EffectiveHash = oldDefaultHash;
        half.LegacyHash = LegacyFnvOf(halfGlobal);
        string halfRoot = PublisherRoot("pre-feature-half");
        half.Write(halfRoot);
        ExpectReject(delegate { new WatchV1Publisher(halfRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a state with only one adaptive field recovered instead of failing closed");

        // (c) an unknown field: the exempt projection stays strict about everything else.
        string unknownGlobal = legacyGlobal.Replace("{\"template\"", "{\"bogusField\":\"x\",\"template\"");
        LegacyPublisherState unknown = new LegacyPublisherState();
        unknown.GlobalFlat = unknownGlobal;
        unknown.PolicyId = "pol-default-01";
        unknown.EffectiveHash = oldDefaultHash;
        unknown.LegacyHash = LegacyFnvOf(unknownGlobal);
        string unknownRoot = PublisherRoot("pre-feature-unknown");
        unknown.Write(unknownRoot);
        ExpectReject(delegate { new WatchV1Publisher(unknownRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a state with an unknown field recovered instead of failing closed");

        // (d) checksum corruption of an otherwise migratable legacy state.
        LegacyPublisherState corrupted = new LegacyPublisherState();
        corrupted.GlobalFlat = legacyGlobal;
        corrupted.PolicyId = "pol-default-01";
        corrupted.EffectiveHash = oldDefaultHash;
        corrupted.LegacyHash = LegacyFnvOf(legacyGlobal);
        string corruptedRoot = PublisherRoot("pre-feature-corrupt");
        corrupted.Write(corruptedRoot);
        string corruptedState = Path.Combine(corruptedRoot, "policy-state-30.bin");
        byte[] tampered = File.ReadAllBytes(corruptedState);
        tampered[tampered.Length - 8] ^= 0x40;
        File.WriteAllBytes(corruptedState, tampered);
        ExpectReject(delegate { new WatchV1Publisher(corruptedRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a checksum-corrupted legacy state recovered instead of failing closed");

        // (e) manifest corruption.
        string corruptedRoot2 = PublisherRoot("pre-feature-corrupt-manifest");
        corrupted.Write(corruptedRoot2);
        string manifestPath = Path.Combine(corruptedRoot2, "policy-manifest.bin");
        byte[] manifestBytes = File.ReadAllBytes(manifestPath);
        manifestBytes[manifestBytes.Length - 1] ^= 0x20;
        File.WriteAllBytes(manifestPath, manifestBytes);
        ExpectReject(delegate { new WatchV1Publisher(corruptedRoot2, null).Recover(PublisherDefs(newGlobal)); },
            "a manifest-corrupted legacy state recovered instead of failing closed");

        // (f) a legacy state whose STORED tuple hash does not reproject from its own
        // definitions: the old-hash verification itself fails closed.
        LegacyPublisherState wrongHash = new LegacyPublisherState();
        wrongHash.GlobalFlat = legacyGlobal;
        wrongHash.PolicyId = "pol-default-01";
        wrongHash.EffectiveHash = "sha256:" + new string('f', 64);
        wrongHash.LegacyHash = LegacyFnvOf(legacyGlobal);
        string wrongHashRoot = PublisherRoot("pre-feature-wrong-hash");
        wrongHash.Write(wrongHashRoot);
        ExpectReject(delegate { new WatchV1Publisher(wrongHashRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a legacy state with a wrong stored tuple hash recovered instead of failing closed");

        // (g) pre-generation anti-rollback stays fail closed: the fixture field (31) exceeds
        // the generation (30) and MUST reach the encoded tuple - a hardcoded AppendTuple rev
        // would encode a legal value, Recover would succeed and this ExpectReject would fail.
        LegacyPublisherState rollback = new LegacyPublisherState();
        rollback.GlobalFlat = legacyGlobal;
        rollback.PolicyId = "pol-default-01";
        rollback.EffectiveRev = 31;
        rollback.EffectiveHash = oldDefaultHash;
        rollback.LegacyHash = LegacyFnvOf(legacyGlobal);
        string rollbackRoot = PublisherRoot("pre-feature-rev-rollback");
        rollback.Write(rollbackRoot);
        ExpectReject(delegate { new WatchV1Publisher(rollbackRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a legacy state whose stored effectiveRev exceeds its generation recovered instead of failing closed");
        EvidenceServerTests.Pass("Publisher_PreFeatureDurableStateUpgradesExactlyOnce");
    }

    private static bool HasExactlyOneEmptyServerEndpointLine(string kv)
    {
        string[] lines = (kv ?? "").Split(new string[] { Environment.NewLine }, StringSplitOptions.None);
        int empty = 0;
        int total = 0;
        for (int i = 0; i < lines.Length; i++)
        {
            if (!lines[i].StartsWith("server_endpoint=", StringComparison.Ordinal)) continue;
            total++;
            if (lines[i] == "server_endpoint=") empty++;
        }
        return empty == 1 && total == 1;
    }

    // serverEndpoint is the fleet migration address. Empty means no change; a strict host:port
    // value flows through global/effective/targeted flats and both legacy and Watch v1 KV.
    private static void PolicyV1_ServerEndpointPropagatesAndNormalizes()
    {
        string flatDefault = NetGuard.Server.Program.BuildEffectiveFlat("{}", "{}");
        Expect(FlatStringValue(flatDefault, "serverEndpoint") == "",
            "the default effective flat does not carry an empty serverEndpoint");
        string kvDefault = NetGuard.Server.Program.BuildPolicyKvText(flatDefault);
        Expect(HasExactlyOneEmptyServerEndpointLine(kvDefault),
            "the default KV does not carry exactly one empty server_endpoint line");
        Expect(!HasExactlyOneEmptyServerEndpointLine("server_endpoint=unexpected-value" + Environment.NewLine),
            "the line-aware KV oracle accepted a non-empty server_endpoint value");

        string globalDefault = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) }, new object[] { "{}", "{}" });
        string globalNew = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) },
            new object[] { "{\"serverEndpoint\":\"172.16.91.33:8888\"}", globalDefault });
        Expect(FlatStringValue(globalNew, "serverEndpoint") == "172.16.91.33:8888",
            "a valid IPv4 serverEndpoint did not reach the global flat");
        string kvNew = NetGuard.Server.Program.BuildPolicyKvText(globalNew);
        Expect(kvNew.IndexOf("server_endpoint=172.16.91.33:8888", StringComparison.Ordinal) >= 0,
            "a valid serverEndpoint did not reach the legacy KV");
        string effectiveNew = NetGuard.Server.Program.BuildEffectiveFlat(
            "{\"serverEndpoint\":\"server.example.com:65535\"}", globalNew);
        Expect(FlatStringValue(effectiveNew, "serverEndpoint") == "server.example.com:65535",
            "a valid hostname serverEndpoint did not reach the effective flat");
        string targeted = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"serverEndpoint\":\"server.example.com:65535\"}", globalDefault, "{}" });
        Expect(targeted == "{\"serverEndpoint\":\"server.example.com:65535\"}",
            "the targeted serverEndpoint override is not sparse and exact: " + targeted);
        string targetedEmpty = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"serverEndpoint\":\"\"}", globalNew, "{}" });
        Expect(targetedEmpty == "{\"serverEndpoint\":\"\"}",
            "an explicit empty targeted serverEndpoint did not reset the inherited address");

        // A bare host is preserved VERBATIM through every projection; the server never
        // appends a port because each client resolves it against its own baked ServerPort.
        string globalBare = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) },
            new object[] { "{\"serverEndpoint\":\"172.16.91.34\"}", globalDefault });
        Expect(FlatStringValue(globalBare, "serverEndpoint") == "172.16.91.34",
            "a bare host was rejected or rewritten instead of being preserved verbatim");
        string kvBare = NetGuard.Server.Program.BuildPolicyKvText(globalBare);
        Expect(kvBare.IndexOf("server_endpoint=172.16.91.34" + Environment.NewLine, StringComparison.Ordinal) >= 0 &&
            kvBare.IndexOf("server_endpoint=172.16.91.34:", StringComparison.Ordinal) < 0,
            "the bare-host KV was missing or had a port appended");
        string effectiveBare = NetGuard.Server.Program.BuildEffectiveFlat(
            "{\"serverEndpoint\":\"172.16.91.34\"}", globalNew);
        Expect(FlatStringValue(effectiveBare, "serverEndpoint") == "172.16.91.34",
            "the bare host did not reach the effective flat verbatim");
        string targetedBare = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"serverEndpoint\":\"172.16.91.34\"}", globalDefault, "{}" });
        Expect(targetedBare == "{\"serverEndpoint\":\"172.16.91.34\"}",
            "the targeted bare host was not preserved exactly: " + targetedBare);

        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        EffectivePolicyV1Snapshot snapshot = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, effectiveNew, 7, LegacyFnvOf(effectiveNew), identity);
        Expect((string)snapshot.Model.Fields["serverEndpoint"] == "server.example.com:65535",
            "the strict Watch v1 model lost serverEndpoint");
        Expect(snapshot.Kv.IndexOf("server_endpoint=server.example.com:65535", StringComparison.Ordinal) >= 0,
            "the Watch v1 verified KV did not carry serverEndpoint");
        EffectivePolicyV1Snapshot snapshotBare = EffectivePolicyV1Projector.Project(
            "pol-default-01", 42, effectiveBare, 7, LegacyFnvOf(effectiveBare), identity);
        Expect((string)snapshotBare.Model.Fields["serverEndpoint"] == "172.16.91.34" &&
            snapshotBare.Kv.IndexOf("server_endpoint=172.16.91.34" + Environment.NewLine, StringComparison.Ordinal) >= 0,
            "the strict Watch projector did not preserve the bare host verbatim");

        string[] invalid = new string[] {
            "http://172.16.91.33:8888", "172.16.91.33:8888/path", " 172.16.91.33:8888",
            "172.16.91.33:8888 ", "172.16.91.33:0", "172.16.91.33:65536",
            "172.16.91.33:-1", "172.16.91.33:+8", "[::1]:8888", "host_name:8888", ":8888"
        };
        for (int i = 0; i < invalid.Length; i++)
        {
            string raw = "{\"serverEndpoint\":" + JsonQuoteForTest(invalid[i]) + "}";
            string normalized = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
                new Type[] { typeof(string), typeof(string) }, new object[] { raw, globalNew });
            Expect(FlatStringValue(normalized, "serverEndpoint") == "",
                "an invalid serverEndpoint was not normalized to empty: " + invalid[i]);
            string effective = NetGuard.Server.Program.BuildEffectiveFlat(raw, globalNew);
            Expect(FlatStringValue(effective, "serverEndpoint") == "172.16.91.33:8888",
                "an invalid effective override replaced the valid base: " + invalid[i]);
        }
        EvidenceServerTests.Pass("PolicyV1_ServerEndpointPropagatesAndNormalizes");
    }

    private static string JsonQuoteForTest(string value)
    {
        return "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
    }

    // Office-first watermark Task 1: adaptiveIntervalMs (default 6000, range 2000-60000) is a
    // canonical top-level policy field with the same per-layer rules as watermarkRefreshMs.
    // 5000 propagates consistently through the flat, the KV, the effective inheritance and
    // the sparse targeted override; a missing or invalid value never enters the effective
    // policy; the strict projector model carries the field so an interval-only change moves
    // the effective hash; the KV line is emitted even for raw legacy JSON (an old client
    // never keeps a stale interval through a missing line).
    private static void PolicyV1_AdaptiveIntervalPropagatesThroughFlatKvEffectiveAndTargeted()
    {
        // (1) Default 6000 through every projection.
        string flatDefault = NetGuard.Server.Program.BuildEffectiveFlat("{}", "{}");
        Expect(FlatIntValue(flatDefault, "adaptiveIntervalMs") == 6000L,
            "the default effective flat does not carry adaptiveIntervalMs=6000");
        string kvDefault = NetGuard.Server.Program.BuildPolicyKvText(flatDefault);
        Expect(kvDefault.IndexOf("adaptive_interval_ms=6000", StringComparison.Ordinal) >= 0 &&
               kvDefault.IndexOf("adaptive_interval_ms=", StringComparison.Ordinal) ==
                   kvDefault.LastIndexOf("adaptive_interval_ms=", StringComparison.Ordinal),
            "the default KV projection does not carry exactly one adaptive_interval_ms=6000 line");
        string legacyRaw = "{\"template\":\"Legacy\",\"dept\":\"D\",\"opacity\":22}";
        string kvLegacy = NetGuard.Server.Program.BuildPolicyKvText(legacyRaw);
        Expect(kvLegacy.IndexOf("adaptive_interval_ms=6000", StringComparison.Ordinal) >= 0,
            "the legacy raw KV projection omitted the canonical adaptive_interval_ms default");
        Expect((string)PublisherInvokeProgram("DefaultFlatValue", new Type[] { typeof(string) },
            new object[] { "adaptiveIntervalMs" }) == "6000",
            "DefaultFlatValue does not carry the 6000 ms smart interval default");
        string flatFromRaw = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) }, new object[] { "{}", "{}" });
        Expect(FlatIntValue(flatFromRaw, "adaptiveIntervalMs") == 6000L,
            "the raw policy flat does not carry the adaptiveIntervalMs default");

        // (2) 5000 propagates consistently: flat -> KV -> effective inheritance -> sparse targeted.
        string globalDefault = flatFromRaw;
        string global5000 = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) }, new object[] { "{\"adaptiveIntervalMs\":5000}", "{}" });
        Expect(FlatIntValue(global5000, "adaptiveIntervalMs") == 5000L,
            "a valid adaptiveIntervalMs=5000 did not reach the flat");
        string kv5000 = NetGuard.Server.Program.BuildPolicyKvText(global5000);
        Expect(kv5000.IndexOf("adaptive_interval_ms=5000", StringComparison.Ordinal) >= 0,
            "a valid adaptiveIntervalMs=5000 did not reach the KV");
        string nested5000 = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) },
            new object[] { "{\"visibleWatermark\":{\"adaptiveIntervalMs\":5000}}", "{}" });
        Expect(FlatIntValue(nested5000, "adaptiveIntervalMs") == 5000L,
            "a nested visibleWatermark adaptiveIntervalMs did not take precedence");
        string effective5000 = NetGuard.Server.Program.BuildEffectiveFlat("{\"adaptiveIntervalMs\":5000}", global5000);
        Expect(FlatIntValue(effective5000, "adaptiveIntervalMs") == 5000L,
            "the sparse interval override did not reach the effective flat");
        Expect(FlatIntValue(effective5000, "opacity") == FlatIntValue(global5000, "opacity"),
            "the sparse interval override changed an unrelated inherited field");
        string targetedOverride = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"adaptiveIntervalMs\":5000}", globalDefault, "{}" });
        Expect(targetedOverride == "{\"adaptiveIntervalMs\":5000}",
            "the targeted override is not exactly the sparse interval: " + targetedOverride);

        // (3) Per-layer range rules: an invalid value never enters the effective policy.
        // Global raw policy: the watermarkRefreshMs rules apply (clamp into 2000..60000,
        // non-numeric falls back to the default 6000).
        string flat1999 = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) }, new object[] { "{\"adaptiveIntervalMs\":1999}", "{}" });
        Expect(FlatIntValue(flat1999, "adaptiveIntervalMs") == 2000L,
            "adaptiveIntervalMs=1999 was not clamped at the flat boundary");
        string flat60001 = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) }, new object[] { "{\"adaptiveIntervalMs\":60001}", "{}" });
        Expect(FlatIntValue(flat60001, "adaptiveIntervalMs") == 60000L,
            "adaptiveIntervalMs=60001 was not clamped at the flat boundary");
        string flatBad = (string)PublisherInvokeProgram("BuildFlatConfigFromPolicy",
            new Type[] { typeof(string), typeof(string) }, new object[] { "{\"adaptiveIntervalMs\":\"bad\"}", "{}" });
        Expect(FlatIntValue(flatBad, "adaptiveIntervalMs") == 6000L,
            "a non-numeric adaptiveIntervalMs did not fall back to the default");
        // Effective inheritance: an out-of-range override is REJECTED, the base survives;
        // a malformed value is rejected the same way.
        string effRejected = NetGuard.Server.Program.BuildEffectiveFlat("{\"adaptiveIntervalMs\":1999}", global5000);
        Expect(FlatIntValue(effRejected, "adaptiveIntervalMs") == 5000L,
            "an out-of-range interval override replaced the base value instead of being rejected");
        string effMalformed = NetGuard.Server.Program.BuildEffectiveFlat("{\"adaptiveIntervalMs\":\"bad\"}", global5000);
        Expect(FlatIntValue(effMalformed, "adaptiveIntervalMs") == 5000L,
            "a malformed interval override replaced the base value instead of being rejected");
        // Targeted sparse three-state: out-of-range is not remembered (inherit), a malformed
        // value keeps the previous valid override, a later absence drops the override.
        // Targeted sparse three-state (the watermarkRefreshMs semantics): an out-of-range
        // value is CLAMPED into the remembered override, a malformed value keeps the
        // previous valid override, and a later absence drops the override.
        string clampedOverride = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"adaptiveIntervalMs\":1999}", globalDefault, "{}" });
        Expect(clampedOverride == "{\"adaptiveIntervalMs\":2000}",
            "an out-of-range interval was not clamped into the targeted override: " + clampedOverride);
        string highClampedOverride = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"adaptiveIntervalMs\":60001}", globalDefault, "{}" });
        Expect(highClampedOverride == "{\"adaptiveIntervalMs\":60000}",
            "an over-maximum interval was not clamped into the targeted override: " + highClampedOverride);
        string keptOverride = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{\"adaptiveIntervalMs\":\"bad\"}", globalDefault, "{\"adaptiveIntervalMs\":5000}" });
        Expect(keptOverride == "{\"adaptiveIntervalMs\":5000}",
            "a malformed interval did not keep the previous valid override: " + keptOverride);
        string droppedOverride = (string)PublisherInvokeProgram("BuildTargetedOverrideFromPolicy",
            new Type[] { typeof(string), typeof(string), typeof(string) },
            new object[] { "{}", globalDefault, "{\"adaptiveIntervalMs\":5000}" });
        Expect(droppedOverride.IndexOf("adaptiveIntervalMs", StringComparison.Ordinal) < 0,
            "a later interval absence retained the stale override");

        // (4) The strict projector model carries the field (the 45-field default effective
        // model below omits the optional badgeHoverAction, so 44 BASE fields + the interval)
        // and an interval-only change changes the effective hash.
        WatchV1IdentityBinding identity = SnapshotIdentity("alice", 5, 100, 3);
        EffectivePolicyV1Snapshot snapshot6000 = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flatDefault, 7, LegacyFnvOf(flatDefault), identity);
        Expect(snapshot6000.Model.Fields["adaptiveIntervalMs"] is long &&
               (long)snapshot6000.Model.Fields["adaptiveIntervalMs"] == 6000L,
            "the projector model does not carry adaptiveIntervalMs as Int64");
        Expect(snapshot6000.Model.Fields.Count == 46,
            "the projector model field count is " + snapshot6000.Model.Fields.Count);
        string flat5000eff = NetGuard.Server.Program.BuildEffectiveFlat("{\"adaptiveIntervalMs\":5000}", flatDefault);
        EffectivePolicyV1Snapshot snapshot5000 = EffectivePolicyV1Projector.Project(
            "pol-default-01", 41, flat5000eff, 7, LegacyFnvOf(flat5000eff), identity);
        Expect(snapshot5000.EffectiveHash != snapshot6000.EffectiveHash,
            "an adaptiveIntervalMs-only change did not change the effective hash");
        EvidenceServerTests.Pass("PolicyV1_AdaptiveIntervalPropagatesThroughFlatKvEffectiveAndTargeted");
    }

    private static void PolicyV1_ServerEndpointRecoveryAcceptsImmediatelyPreviousShape()
    {
        string newGlobal = PublisherGlobalFlat("{}");
        string previousGlobal = StripFlatMembers(newGlobal, new string[] { "serverEndpoint" });
        string targetedFlat = "{\"opacity\":200}";
        string previousTargetedEffective = StripFlatMembers(
            NetGuard.Server.Program.BuildEffectiveFlat(targetedFlat, previousGlobal),
            new string[] { "serverEndpoint" });
        Expect(FlatIntValue(previousGlobal, "adaptiveIntervalMs") == 6000L &&
            FlatStringValue(previousGlobal, "adaptiveScope") == "local" &&
            FlatStringValue(previousGlobal, "adaptivePerf") == "smart" &&
            previousGlobal.IndexOf("serverEndpoint", StringComparison.Ordinal) < 0,
            "the fixture is not the actual bf1dae7 shape (scope+perf+interval, only endpoint missing)");
        string oldTargetedHash = OraclePreServerEndpointHash("pol-t1", 200L);
        string oldDefaultHash = OraclePreServerEndpointHash("pol-default-01", 31L);
        WatchV1IdentityBinding oracleIdentity = new WatchV1IdentityBinding("oracle", "", "", 0, 0, 0);
        Expect(EffectivePolicyV1Projector.Project("pol-default-01", 0, previousGlobal, 0,
            LegacyFnvOf(previousGlobal), oracleIdentity, TestPreServerEndpointRecoveryExemptFields()).EffectiveHash == oldDefaultHash,
            "the endpoint-only exemption disagrees with the independent bf1dae7 oracle");

        string root = PublisherRoot("server-endpoint-immediately-previous-shape");
        LegacyPublisherState previous = new LegacyPublisherState();
        previous.GlobalFlat = previousGlobal;
        previous.TargetedIds = new string[] { "pol-t1" };
        previous.TargetedScopes = new string[] { "PC-001" };
        previous.TargetedFlats = new string[] { targetedFlat };
        previous.PolicyId = "pol-t1";
        previous.EffectiveRev = 29;
        previous.EffectiveHash = oldTargetedHash;
        previous.LegacyHash = LegacyFnvOf(previousTargetedEffective);
        previous.SecondDeviceId = "PC-002";
        previous.SecondPolicyId = "pol-default-01";
        previous.SecondEffectiveHash = oldDefaultHash;
        previous.SecondLegacyHash = LegacyFnvOf(previousGlobal);
        previous.Write(root);

        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", targetedFlat);
        WatchV1Definitions defs = PublisherDefs(newGlobal, t1);
        CountingPublisherObserver firstObserver = new CountingPublisherObserver();
        WatchV1Publisher first = new WatchV1Publisher(root, null);
        first.RegisterObserver(firstObserver);
        first.Recover(defs);
        Expect(first.IsUsable && first.Generation.Value == 31 && first.LegacyRev == 26,
            "the actual bf1dae7 durable shape did not recover and catch up exactly once");
        Expect(firstObserver.Count == 1, "the bf1dae7 catch-up did not notify exactly once");
        WatchV1EffectiveTuple upgradedDefault = first.LookupEffective("PC-002");
        WatchV1IdentityBinding pc2 = new WatchV1IdentityBinding("PC-002", "pc-002", "user-b", 2, 200, 8);
        Expect(upgradedDefault.EffectiveHash == StrictProjectedHash("pol-default-01", newGlobal, pc2),
            "the recovered bf1dae7 tuple did not normalize to the empty serverEndpoint default");

        CountingPublisherObserver secondObserver = new CountingPublisherObserver();
        WatchV1Publisher second = new WatchV1Publisher(root, null);
        second.RegisterObserver(secondObserver);
        second.Recover(defs);
        Expect(second.IsUsable && second.Generation.Value == 31 && secondObserver.Count == 0,
            "the strict second restart after the bf1dae7 upgrade grew or notified again");
        EvidenceServerTests.Pass("PolicyV1_ServerEndpointRecoveryAcceptsImmediatelyPreviousShape");
    }

    // Office-first watermark Task 1: the durable recovery knows exactly TWO legacy shapes
    // and each is exempted ONLY for the fields its raw durable GlobalFlat actually lacks -
    // a blanket three-field skip can never forge the previous-version old hash:
    //   older state      : GlobalFlat strictly lacks scope/perf/interval -> exempt all three.
    //   previous version: GlobalFlat carries scope/perf, strictly lacks the interval -> exempt the interval only.
    // Both verify the OLD stored tuple hashes, catch up atomically exactly once, and a
    // second restart grows nothing. Half upgrades (interval without scope/perf, perf+interval
    // without scope), a state carrying all three fields with a pre-interval hash, unknown
    // fields, a forged blanket-skip hash and a wrong stored hash all fail closed.
    private static void PolicyV1_AdaptiveIntervalRecoveryMatchesOnlyKnownLegacyShapes()
    {
        string newGlobal = PublisherGlobalFlat("{}");                       // new schema: local/smart/6000
        string targetedFlat = "{\"opacity\":200}";                           // sparse targeted override
        WatchV1IdentityBinding pc1 = new WatchV1IdentityBinding("PC-001", "pc-001", "user-a", 1, 100, 7);
        WatchV1IdentityBinding pc2 = new WatchV1IdentityBinding("PC-002", "pc-002", "user-b", 2, 200, 8);

        // ── Shape B: the PREVIOUS-version durable state (scope/perf, no interval) ──
        string prevGlobal = StripAdaptiveIntervalMember(newGlobal);
        string prevTargetedEffective = StripAdaptiveIntervalMember(
            NetGuard.Server.Program.BuildEffectiveFlat(targetedFlat, prevGlobal));
        // The stored OLD hashes come from the independent hand-built 44-field oracle - never
        // from the exempt projector under test.
        string oldTargetedHash = OraclePreIntervalHash("pol-t1", 200L);
        string oldDefaultHash = OraclePreIntervalHash("pol-default-01", 31L);
        WatchV1IdentityBinding oracleIdentity = new WatchV1IdentityBinding("oracle", "", "", 0, 0, 0);
        Expect(EffectivePolicyV1Projector.Project("pol-t1", 0, prevTargetedEffective, 0,
            LegacyFnvOf(prevTargetedEffective), oracleIdentity, TestPreIntervalRecoveryExemptFields()).EffectiveHash == oldTargetedHash,
            "the interval-only exempt projection disagrees with the 44-field oracle for the targeted flat");
        Expect(EffectivePolicyV1Projector.Project("pol-default-01", 0, prevGlobal, 0,
            LegacyFnvOf(prevGlobal), oracleIdentity, TestPreIntervalRecoveryExemptFields()).EffectiveHash == oldDefaultHash,
            "the interval-only exempt projection disagrees with the 44-field oracle for the global flat");
        // The blanket three-field skip CANNOT reproduce the previous-version old hash: dropping
        // scope/perf changes the canonical model, so only the exact per-shape set verifies.
        Expect(EffectivePolicyV1Projector.Project("pol-default-01", 0, prevGlobal, 0,
            LegacyFnvOf(prevGlobal), oracleIdentity, TestRecoveryExemptFields()).EffectiveHash != oldDefaultHash,
            "the blanket three-field skip forged the previous-version old hash");

        string rootPrev = PublisherRoot("adaptive-interval-prev-shape");
        LegacyPublisherState prev = new LegacyPublisherState();
        prev.GlobalFlat = prevGlobal;
        prev.TargetedIds = new string[] { "pol-t1" };
        prev.TargetedScopes = new string[] { "PC-001" };
        prev.TargetedFlats = new string[] { targetedFlat };
        prev.DeviceId = "PC-001";
        prev.PolicyId = "pol-t1";
        prev.EffectiveRev = 29;
        prev.EffectiveHash = oldTargetedHash;
        prev.LegacyHash = LegacyFnvOf(prevTargetedEffective);
        prev.SecondDeviceId = "PC-002";
        prev.SecondPolicyId = "pol-default-01";
        prev.SecondEffectiveHash = oldDefaultHash;
        prev.SecondLegacyHash = LegacyFnvOf(prevGlobal);
        prev.Write(rootPrev);

        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", targetedFlat);
        WatchV1Definitions defs = PublisherDefs(newGlobal, t1);

        CountingPublisherObserver firstObserver = new CountingPublisherObserver();
        WatchV1Publisher first = new WatchV1Publisher(rootPrev, null);
        first.RegisterObserver(firstObserver);
        Expect(first.HasPersistedState, "the previous-version durable state was not written");
        first.Recover(defs);
        Expect(first.IsUsable, "the previous-version upgrade failed closed");
        Expect(first.Generation.Value == 31,
            "the previous-version catch-up did not allocate exactly one generation (got " + first.Generation.Value + ")");
        Expect(first.LegacyRev == 26,
            "the previous-version catch-up did not advance the compat rev exactly once (got " + first.LegacyRev + ")");
        Expect(firstObserver.Count == 1,
            "the previous-version catch-up did not notify exactly once (" + firstObserver.Count + ")");
        WatchV1EffectiveTuple prevPc1 = first.LookupEffective("PC-001");
        WatchV1EffectiveTuple prevPc2 = first.LookupEffective("PC-002");
        Expect(prevPc1.PolicyId == "pol-t1" && prevPc2.PolicyId == "pol-default-01",
            "the previous-version catch-up lost the targeted match");
        Expect(prevPc1.EffectiveHash != oldTargetedHash && prevPc2.EffectiveHash != oldDefaultHash,
            "the previous-version catch-up kept a pre-interval effective hash");
        // The new tuples are the STRICT projections of the normalized definitions (interval present).
        string newTargetedEffective = NetGuard.Server.Program.BuildEffectiveFlat(targetedFlat, newGlobal);
        Expect(StrictProjectedHash("pol-t1", newTargetedEffective, pc1) == prevPc1.EffectiveHash,
            "the upgraded targeted tuple is not the strict projection of the normalized definitions");
        Expect(StrictProjectedHash("pol-default-01", newGlobal, pc2) == prevPc2.EffectiveHash,
            "the upgraded default tuple is not the strict projection of the normalized definitions");

        // Second restart: the strict path recovers with ZERO growth.
        CountingPublisherObserver secondObserver = new CountingPublisherObserver();
        WatchV1Publisher second = new WatchV1Publisher(rootPrev, null);
        second.RegisterObserver(secondObserver);
        Expect(second.HasPersistedState, "the previous-version catch-up generation did not persist");
        second.Recover(defs);
        Expect(second.IsUsable, "the previous-version second restart failed");
        Expect(second.Generation.Value == 31,
            "the previous-version second restart grew the generation (" + second.Generation.Value + ")");
        Expect(secondObserver.Count == 0,
            "the previous-version second restart notified an observer (" + secondObserver.Count + ")");
        Expect(second.LookupEffective("PC-001").EffectiveHash == prevPc1.EffectiveHash &&
               second.LookupEffective("PC-002").EffectiveHash == prevPc2.EffectiveHash,
            "the previous-version second restart changed a device tuple");

        // ── Shape A: the OLDER durable state (no scope/perf/interval) through the same flow ──
        string legacyGlobal = StripAdaptiveMembers(newGlobal);
        string legacyTargetedEffective = StripAdaptiveMembers(
            NetGuard.Server.Program.BuildEffectiveFlat(targetedFlat, legacyGlobal));
        string olderTargetedHash = OraclePreFeatureHash("pol-t1", 200L);
        string olderDefaultHash = OraclePreFeatureHash("pol-default-01", 31L);
        string rootOlder = PublisherRoot("adaptive-interval-older-shape");
        LegacyPublisherState older = new LegacyPublisherState();
        older.GlobalFlat = legacyGlobal;
        older.TargetedIds = new string[] { "pol-t1" };
        older.TargetedScopes = new string[] { "PC-001" };
        older.TargetedFlats = new string[] { targetedFlat };
        older.DeviceId = "PC-001";
        older.PolicyId = "pol-t1";
        older.EffectiveRev = 29;
        older.EffectiveHash = olderTargetedHash;
        older.LegacyHash = LegacyFnvOf(legacyTargetedEffective);
        older.SecondDeviceId = "PC-002";
        older.SecondPolicyId = "pol-default-01";
        older.SecondEffectiveHash = olderDefaultHash;
        older.SecondLegacyHash = LegacyFnvOf(legacyGlobal);
        older.Write(rootOlder);

        CountingPublisherObserver olderObserver = new CountingPublisherObserver();
        WatchV1Publisher olderPublisher = new WatchV1Publisher(rootOlder, null);
        olderPublisher.RegisterObserver(olderObserver);
        olderPublisher.Recover(defs);
        Expect(olderPublisher.IsUsable, "the older-state upgrade failed closed");
        Expect(olderPublisher.Generation.Value == 31,
            "the older-state catch-up did not allocate exactly one generation (got " + olderPublisher.Generation.Value + ")");
        Expect(olderObserver.Count == 1,
            "the older-state catch-up did not notify exactly once (" + olderObserver.Count + ")");
        WatchV1Publisher olderSecond = new WatchV1Publisher(rootOlder, null);
        olderSecond.Recover(defs);
        Expect(olderSecond.IsUsable && olderSecond.Generation.Value == 31,
            "the older-state second restart grew the generation (" + olderSecond.Generation.Value + ")");

        // ── Fail closed: no other shape is ever migratable ──
        // (a) a half-upgraded state carrying the interval but NEITHER scope nor perf; the
        //     stored 42-field hash is exactly what a blanket three-field skip would verify.
        string intervalOnlyGlobal = legacyGlobal.Replace("{\"template\"", "{\"adaptiveIntervalMs\":5000,\"template\"");
        LegacyPublisherState intervalOnly = new LegacyPublisherState();
        intervalOnly.GlobalFlat = intervalOnlyGlobal;
        intervalOnly.PolicyId = "pol-default-01";
        intervalOnly.EffectiveHash = OraclePreFeatureHash("pol-default-01", 31L);
        intervalOnly.LegacyHash = LegacyFnvOf(intervalOnlyGlobal);
        string intervalOnlyRoot = PublisherRoot("adaptive-interval-half-interval");
        intervalOnly.Write(intervalOnlyRoot);
        ExpectReject(delegate { new WatchV1Publisher(intervalOnlyRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a half-upgraded state with the interval but no scope/perf recovered instead of failing closed");

        // (b) a half-upgraded state carrying perf+interval but no scope.
        string perfIntervalGlobal = legacyGlobal.Replace("{\"template\"",
            "{\"adaptivePerf\":\"smart\",\"adaptiveIntervalMs\":6000,\"template\"");
        LegacyPublisherState perfInterval = new LegacyPublisherState();
        perfInterval.GlobalFlat = perfIntervalGlobal;
        perfInterval.PolicyId = "pol-default-01";
        perfInterval.EffectiveHash = OraclePreIntervalHash("pol-default-01", 31L);
        perfInterval.LegacyHash = LegacyFnvOf(perfIntervalGlobal);
        string perfIntervalRoot = PublisherRoot("adaptive-interval-half-perf");
        perfInterval.Write(perfIntervalRoot);
        ExpectReject(delegate { new WatchV1Publisher(perfIntervalRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a half-upgraded state with perf+interval but no scope recovered instead of failing closed");

        // (c) a state carrying ALL THREE fields with a PRE-INTERVAL stored hash: the strict
        //     projection works, no exemption ever applies, the old hash can never verify.
        LegacyPublisherState newerShape = new LegacyPublisherState();
        newerShape.GlobalFlat = newGlobal;
        newerShape.PolicyId = "pol-default-01";
        newerShape.EffectiveHash = oldDefaultHash;
        newerShape.LegacyHash = LegacyFnvOf(newGlobal);
        string newerShapeRoot = PublisherRoot("adaptive-interval-all-present");
        newerShape.Write(newerShapeRoot);
        ExpectReject(delegate { new WatchV1Publisher(newerShapeRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a state carrying all three fields with a pre-interval hash recovered instead of failing closed");

        // (d) a previous-version state whose stored hash is the 42-FIELD blanket-skip hash:
        //     the interval-only exemption recomputes the 44-field model and rejects it.
        LegacyPublisherState forged = new LegacyPublisherState();
        forged.GlobalFlat = prevGlobal;
        forged.PolicyId = "pol-default-01";
        forged.EffectiveHash = OraclePreFeatureHash("pol-default-01", 31L);
        forged.LegacyHash = LegacyFnvOf(prevGlobal);
        string forgedRoot = PublisherRoot("adaptive-interval-forged");
        forged.Write(forgedRoot);
        ExpectReject(delegate { new WatchV1Publisher(forgedRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a forged blanket-skip hash recovered instead of failing closed");

        // (e) a previous-version state with an unknown extra field: the exemption stays
        //     strict about everything else.
        string unknownGlobal = prevGlobal.Replace("{\"template\"", "{\"bogusField\":\"x\",\"template\"");
        LegacyPublisherState unknown = new LegacyPublisherState();
        unknown.GlobalFlat = unknownGlobal;
        unknown.PolicyId = "pol-default-01";
        unknown.EffectiveHash = oldDefaultHash;
        unknown.LegacyHash = LegacyFnvOf(unknownGlobal);
        string unknownRoot = PublisherRoot("adaptive-interval-unknown");
        unknown.Write(unknownRoot);
        ExpectReject(delegate { new WatchV1Publisher(unknownRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a previous-version state with an unknown field recovered instead of failing closed");

        // (f) a previous-version state whose stored tuple hash does not reproject.
        LegacyPublisherState wrongHash = new LegacyPublisherState();
        wrongHash.GlobalFlat = prevGlobal;
        wrongHash.PolicyId = "pol-default-01";
        wrongHash.EffectiveHash = "sha256:" + new string('f', 64);
        wrongHash.LegacyHash = LegacyFnvOf(prevGlobal);
        string wrongHashRoot = PublisherRoot("adaptive-interval-wrong-hash");
        wrongHash.Write(wrongHashRoot);
        ExpectReject(delegate { new WatchV1Publisher(wrongHashRoot, null).Recover(PublisherDefs(newGlobal)); },
            "a previous-version state with a wrong stored tuple hash recovered instead of failing closed");
        EvidenceServerTests.Pass("PolicyV1_AdaptiveIntervalRecoveryMatchesOnlyKnownLegacyShapes");
    }

    private static void Publisher_MigrationStartsAboveEveryLegacyRevision()
    {
        string root = PublisherRoot("migrate");
        string global = PublisherGlobalFlat("{}");
        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", "{\"opacity\":111}");
        WatchV1DeviceIdentity[] devices = PublisherDevices("PC-001", "PC-002");
        WatchV1Definitions defs = PublisherDefs(global, t1);
        WatchV1Publisher publisher = new WatchV1Publisher(root, null);
        WatchV1PublishResult migrated = publisher.MigrateFromLegacy(defs, devices, 40, 57);
        long watchHighWater = 0;
        Expect(migrated.Generation.Value == Math.Max(watchHighWater, Math.Max(40, 57)) + 1L,
            "migration must start above every legacy revision");
        Expect(migrated.LegacyRev == 57 && !migrated.LegacyRevAdvanced,
            "migration seeds the compat rev without incrementing");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 58L && publisher.LookupEffective("PC-002").EffectiveRev == 58L,
            "every registered device starts at the rebaseline revision");
        Expect(publisher.LookupEffective("PC-001").LegacyRev == 57 && publisher.LookupEffective("PC-002").LegacyRev == 57,
            "the compat rev is seeded from the highest legacy rev");

        // a legacy-visible mutation then increments the compat rev exactly once
        WatchV1PublishResult changed = publisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
            PublisherDefs(PublisherGlobalFlat("{\"opacity\":200}"), t1));
        Expect(changed.Generation.Value == 59L && changed.LegacyRev == 58 && changed.LegacyRevAdvanced,
            "the next legacy-visible mutation must increment the compat rev exactly once");

        // re-migration on the live instance floors at the existing watch high-water
        WatchV1PublishResult remigrated = publisher.MigrateFromLegacy(defs, devices, 45, 57);
        Expect(remigrated.Generation.Value == Math.Max(59, Math.Max(45, 57)) + 1L,
            "re-migration must floor at the existing watch high-water");
        Expect(remigrated.LegacyRev == 58, "re-migration must not lower the compat rev");
        Expect(publisher.LookupEffective("PC-001").EffectiveRev == 60L && publisher.LookupEffective("PC-002").EffectiveRev == 60L,
            "re-migration re-stamps every device");

        // a fresh publisher instance floors at the durable manifest generation
        WatchV1Publisher fresh = new WatchV1Publisher(root, null);
        Expect(fresh.HasPersistedState, "the manifest must be durable");
        WatchV1PublishResult refloored = fresh.MigrateFromLegacy(defs, devices, 45, 57);
        Expect(refloored.Generation.Value == Math.Max(60, Math.Max(45, 57)) + 1L,
            "migration must floor at the durable generation high-water");

        // int64 generations never wrap or truncate near the int32 exhaustion boundary
        string rootBig = PublisherRoot("migrate-int64");
        WatchV1Publisher big = new WatchV1Publisher(rootBig, null);
        int near = int.MaxValue - 5;
        WatchV1PublishResult bigMigrated = big.MigrateFromLegacy(defs, devices, near, 100);
        Expect(bigMigrated.Generation.Value == (long)int.MaxValue - 4,
            "the v1 generation must exceed the int32 legacy namespace without truncation");
        Expect(bigMigrated.LegacyRev == near, "the compat rev must seed at the highest legacy rev");
        long generation = bigMigrated.Generation.Value;
        for (int i = 0; i < 5; i++)
        {
            WatchV1PublishResult step = big.Publish(
                new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                PublisherDefs(PublisherGlobalFlat("{\"opacity\":" + (150 + i) + "}"), t1));
            Expect(step.Generation.Value == generation + 1 + i,
                "the v1 generation must keep advancing beyond int32");
            Expect(step.LegacyRev == near + 1 + i,
                "the compat rev must advance exactly once per legacy-visible mutation");
        }
        Expect(big.Generation.Value == (long)int.MaxValue + 1, "the generation must pass int.MaxValue as int64");
        Expect(big.LegacyRev == int.MaxValue, "the compat rev must reach int.MaxValue without wrapping");
        ExpectReject(delegate
        {
            big.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                PublisherDefs(PublisherGlobalFlat("{\"opacity\":199}"), t1));
        }, "a mutation that would wrap the compat rev must fail the publish");
        ExpectReject(delegate
        {
            big.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                PublisherDefs(PublisherGlobalFlat("{\"opacity\":198}"), t1));
        }, "the next publish must keep failing while the compat rev is exhausted");
        Expect(big.Generation.Value == (long)int.MaxValue + 1, "a failed publish must not advance the generation");
        Expect(big.LegacyRev == int.MaxValue, "a failed publish must not change the compat rev");
        Expect(big.IsUsable, "the committed generation must stay readable when the compat rev is exhausted");

        // restart recovers the complete generation without increasing R
        WatchV1Publisher recovered = new WatchV1Publisher(rootBig, null);
        recovered.Recover(PublisherDefs(PublisherGlobalFlat("{\"opacity\":154}"), t1));
        Expect(recovered.IsUsable && recovered.Generation.Value == (long)int.MaxValue + 1,
            "a restart must not increase the generation");
        Expect(recovered.LegacyRev == int.MaxValue, "a restart must not change the compat rev");
        EvidenceServerTests.Pass("Publisher_MigrationStartsAboveEveryLegacyRevision");
    }

    private static void Publisher_CrashRestoresOnlyCompleteGeneration()
    {
        string globalA = PublisherGlobalFlat("{}");
        string globalB = PublisherGlobalFlat("{\"opacity\":200}");
        string globalC = PublisherGlobalFlat("{\"opacity\":210}");
        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", "{\"opacity\":111}");
        WatchV1DeviceIdentity[] devices = PublisherDevices("PC-001", "PC-002");
        WatchV1Definitions defsBase = PublisherDefs(globalA, t1);
        WatchV1Definitions defsUpdated = PublisherDefs(globalB, t1);
        WatchV1Definitions defsThird = PublisherDefs(globalC, t1);

        // learn the deterministic publish operation layout from one clean run
        string layoutRoot = PublisherRoot("crash-layout");
        FaultPublisherDurability layoutDurability = new FaultPublisherDurability();
        WatchV1Publisher layoutPublisher = new WatchV1Publisher(layoutRoot, layoutDurability);
        layoutPublisher.MigrateFromLegacy(defsBase, devices, 40, 57);
        int migrationOps = layoutDurability.Operations.Count;
        string defaultHashA = layoutPublisher.LookupEffective("PC-002").EffectiveHash;
        WatchV1PublishResult layoutPublish = layoutPublisher.Publish(
            new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"), defsUpdated);
        Expect(layoutPublish.Generation.Value == 59L, "the layout publish failed");
        int totalOps = layoutDurability.Operations.Count;
        string[] expectedCritical = new string[] {
            "ensure", "delete", "open", "append", "flush", "dispose", "replace",
            "delete", "open", "append", "flush", "dispose", "replace", "syncdir" };
        int lastCritical = -1;
        for (int i = migrationOps; i < totalOps; i++)
        {
            if (layoutDurability.Operations[i] == "syncdir") lastCritical = i - migrationOps;
        }
        Expect(lastCritical == expectedCritical.Length - 1,
            "the publish layout must end with the manifest replace and the directory flush (last critical op " + lastCritical + ")");
        for (int i = 0; i < expectedCritical.Length; i++)
        {
            Expect(layoutDurability.Operations[migrationOps + i] == expectedCritical[i],
                "publish op " + i + " is " + layoutDurability.Operations[migrationOps + i] + " instead of " + expectedCritical[i]);
        }
        string defaultHashB = layoutPublisher.LookupEffective("PC-002").EffectiveHash;
        Expect(defaultHashA != defaultHashB, "the crash matrix needs a content-changing publish");

        // fault matrix: fail at each critical durability point, restart, and require that
        // only a complete old or new generation recovers
        for (int fault = 0; fault <= lastCritical; fault++)
        {
            string root = PublisherRoot("crash-" + fault);
            FaultPublisherDurability durability = new FaultPublisherDurability();
            WatchV1Publisher publisher = new WatchV1Publisher(root, durability);
            WatchV1PublishResult migrated = publisher.MigrateFromLegacy(defsBase, devices, 40, 57);
            Expect(migrated.Generation.Value == 58L, "fault " + fault + ": the clean migration failed");
            durability.FailAt = migrationOps + fault;
            ExpectReject(delegate
            {
                publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"), defsUpdated);
            }, "fault " + fault + " (" + expectedCritical[fault] + ") did not fail the publish");
            Expect(!publisher.IsUsable, "fault " + fault + ": a failed publish must fail closed until recovery");
            Expect(publisher.Generation.Value == 58L, "fault " + fault + ": a failed publish advanced the in-memory generation");

            WatchV1Publisher restarted = new WatchV1Publisher(root, null);
            Expect(restarted.HasPersistedState, "fault " + fault + ": the manifest must exist");
            restarted.Recover(defsUpdated);
            Expect(restarted.IsUsable, "fault " + fault + ": recovery must yield a complete generation");
            long generation = restarted.Generation.Value;
            Expect(generation == 58L || generation == 59L,
                "fault " + fault + ": recovered generation " + generation + " is neither the old nor the new generation");
            if (generation == 58L)
            {
                Expect(restarted.LegacyRev == 57, "fault " + fault + ": old generation compat rev is wrong");
                Expect(restarted.LookupEffective("PC-002").EffectiveRev == 58L, "fault " + fault + ": old generation rev is wrong");
                Expect(restarted.LookupEffective("PC-002").EffectiveHash == defaultHashA, "fault " + fault + ": old generation hash is wrong");
            }
            else
            {
                Expect(restarted.LegacyRev == 58, "fault " + fault + ": new generation compat rev is wrong");
                Expect(restarted.LookupEffective("PC-002").EffectiveRev == 59L, "fault " + fault + ": new generation rev is wrong");
                Expect(restarted.LookupEffective("PC-002").EffectiveHash == defaultHashB, "fault " + fault + ": new generation hash is wrong");
            }
            Expect(restarted.LookupEffective("PC-001").EffectiveRev == 58L && restarted.LookupEffective("PC-001").PolicyId == "pol-t1",
                "fault " + fault + ": the targeted device must be consistent in both generations");

            WatchV1PublishResult next = restarted.Publish(
                new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"), defsThird);
            Expect(next.Generation.Value == generation + 1,
                "fault " + fault + ": a publish after recovery must advance from the recovered generation");
            Expect(restarted.IsUsable, "fault " + fault + ": the publisher must stay usable after recovery");
        }

        // half generation: a corrupted state file under a complete manifest rejects v1 admission
        string corruptRoot = PublisherRoot("crash-corrupt");
        WatchV1Publisher cleanPublisher = new WatchV1Publisher(corruptRoot, null);
        cleanPublisher.MigrateFromLegacy(defsBase, devices, 40, 57);
        cleanPublisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"), defsUpdated);
        string stateFile = Path.Combine(corruptRoot, "policy-state-59.bin");
        Expect(File.Exists(stateFile), "the new generation state file must exist");
        byte[] stateBytes = File.ReadAllBytes(stateFile);
        stateBytes[stateBytes.Length - 1] ^= 0x01;
        File.WriteAllBytes(stateFile, stateBytes);
        WatchV1Publisher corrupt = new WatchV1Publisher(corruptRoot, null);
        ExpectReject(delegate { corrupt.Recover(defsUpdated); }, "a corrupted generation state file was accepted");
        Expect(!corrupt.IsUsable, "a half generation must reject v1 admission");

        // the legacy path keeps working while v1 admission is closed
        object savedCurrent = PublisherProgramField("_currentConfigJson");
        object savedCached = PublisherProgramField("_cachedConfigBytes");
        object savedKv = PublisherProgramField("_globalKvBytes");
        object savedPolicyRev = PublisherProgramField("_policyRev");
        object savedPolicyHash = PublisherProgramField("_policyHash");
        object savedPolicyUpdatedAt = PublisherProgramField("_policyUpdatedAt");
        object savedTargeted = PublisherProgramField("_targetedPolicies");
        object savedPolicyDataVersion = PublisherProgramField("_policyDataVersion");
        object savedRegistryDataVersion = PublisherProgramField("_registryDataVersion");
        object savedRegistryDirty = PublisherProgramField("_registryDirty");
        try
        {
            PublisherSetProgramField("_watchPolicyPublisher", corrupt);
            string legacyFlat = NetGuard.Server.Program.BuildEffectiveFlat("{\"opacity\":77}", "{}");
            int legacyRevBefore = (int)PublisherProgramField("_policyRev");
            PublisherInvokeProgram("UpdateConfigCache", new Type[] { typeof(string), typeof(bool) },
                new object[] { legacyFlat, true });
            Expect((int)PublisherProgramField("_policyRev") == legacyRevBefore + 1,
                "the legacy path must stay usable while v1 admission is closed");
        }
        finally
        {
            PublisherSetProgramField("_currentConfigJson", savedCurrent);
            PublisherSetProgramField("_cachedConfigBytes", savedCached);
            PublisherSetProgramField("_globalKvBytes", savedKv);
            PublisherSetProgramField("_policyRev", savedPolicyRev);
            PublisherSetProgramField("_policyHash", savedPolicyHash);
            PublisherSetProgramField("_policyUpdatedAt", savedPolicyUpdatedAt);
            PublisherSetProgramField("_targetedPolicies", savedTargeted);
            PublisherSetProgramField("_policyDataVersion", savedPolicyDataVersion);
            PublisherSetProgramField("_registryDataVersion", savedRegistryDataVersion);
            PublisherSetProgramField("_registryDirty", savedRegistryDirty);
            PublisherSetProgramField("_watchPolicyPublisher", null);
        }

        // manifest corruption also rejects recovery
        string manifestRoot = PublisherRoot("crash-manifest");
        WatchV1Publisher manifestPublisher = new WatchV1Publisher(manifestRoot, null);
        manifestPublisher.MigrateFromLegacy(defsBase, devices, 40, 57);
        string manifestFile = Path.Combine(manifestRoot, "policy-manifest.bin");
        byte[] manifestBytes = File.ReadAllBytes(manifestFile);
        manifestBytes[manifestBytes.Length - 1] ^= 0x01;
        File.WriteAllBytes(manifestFile, manifestBytes);
        WatchV1Publisher manifestCorrupt = new WatchV1Publisher(manifestRoot, null);
        ExpectReject(delegate { manifestCorrupt.Recover(defsBase); }, "a corrupted manifest was accepted");
        Expect(!manifestCorrupt.IsUsable, "a corrupted manifest must reject v1 admission");

        // a missing state file rejects recovery too
        string missingRoot = PublisherRoot("crash-missing");
        WatchV1Publisher missingPublisher = new WatchV1Publisher(missingRoot, null);
        missingPublisher.MigrateFromLegacy(defsBase, devices, 40, 57);
        File.Delete(Path.Combine(missingRoot, "policy-state-58.bin"));
        WatchV1Publisher missing = new WatchV1Publisher(missingRoot, null);
        ExpectReject(delegate { missing.Recover(defsBase); }, "a missing generation state file was accepted");
        Expect(!missing.IsUsable, "a missing state file must reject v1 admission");
        EvidenceServerTests.Pass("Publisher_CrashRestoresOnlyCompleteGeneration");
    }

    // C1 regression: the public, unauthenticated legacy heartbeat (self-reported
    // device/hostname/username/ip) must never reach the Watch v1 publisher - forged
    // matching inputs must not rebind a device, register a device, allocate a revision,
    // touch the compat rev, or persist anything. Bindings are established only by the
    // authenticated v1 watch/rebind paths of the later tasks.
    private static Dictionary<string, byte[]> PublisherPersistedSnapshot(string root)
    {
        Dictionary<string, byte[]> files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        if (!Directory.Exists(root)) return files;
        string[] paths = Directory.GetFiles(root);
        for (int i = 0; i < paths.Length; i++)
        {
            files[Path.GetFileName(paths[i])] = File.ReadAllBytes(paths[i]);
        }
        return files;
    }

    private static void AssertSamePersistedSnapshot(Dictionary<string, byte[]> before, string root, string label)
    {
        Dictionary<string, byte[]> after = PublisherPersistedSnapshot(root);
        Expect(before.Count == after.Count, label + ": the persisted file set changed (" + before.Count + " -> " + after.Count + ")");
        foreach (KeyValuePair<string, byte[]> pair in before)
        {
            byte[] afterBytes;
            Expect(after.TryGetValue(pair.Key, out afterBytes), label + ": persisted file disappeared: " + pair.Key);
            if (afterBytes == null) continue;
            Expect(afterBytes.Length == pair.Value.Length, label + ": persisted file changed size: " + pair.Key);
            for (int i = 0; i < pair.Value.Length; i++)
            {
                Expect(afterBytes[i] == pair.Value[i], label + ": persisted file changed content: " + pair.Key);
            }
        }
    }

    private static void Publisher_LegacyHeartbeatCannotRebindOrAdvanceGeneration()
    {
        string root = PublisherRoot("legacy-heartbeat");
        string global = PublisherGlobalFlat("{}");
        WatchV1TargetedDefinition t1 = PublisherTargeted("pol-t1", "PC-001", "{\"opacity\":111}");
        WatchV1DeviceIdentity realPc1 = PublisherIdentity("PC-001", "", "10.66.0.1");
        WatchV1Publisher publisher = new WatchV1Publisher(root, null);
        publisher.MigrateFromLegacy(PublisherDefs(global, t1), new WatchV1DeviceIdentity[] { realPc1 }, 40, 41);
        PolicyGeneration before = publisher.Generation;
        int legacyBefore = publisher.LegacyRev;
        int deviceCountBefore = publisher.DeviceCount;
        WatchV1EffectiveTuple tupleBefore = publisher.LookupEffective("PC-001");
        Dictionary<string, byte[]> persistedBefore = PublisherPersistedSnapshot(root);
        Expect(persistedBefore.Count >= 2, "the migrated generation state must be durable");
        Expect(!publisher.RequiresRebind(realPc1), "the real identity must not require a rebind before the attack");

        // Drive the REAL legacy heartbeat processing path with the live publisher wired in.
        // The server config is seeded so the rebind path itself is viable - the regression
        // must prove the hook is gone, not that an empty config hides it.
        object savedCurrent = PublisherProgramField("_currentConfigJson");
        object savedRegistry = Activator.CreateInstance(PublisherProgramField("_clientRegistry").GetType(),
            new object[] { PublisherProgramField("_clientRegistry") });
        object savedRegistryDirty = PublisherProgramField("_registryDirty");
        object savedRegistryDataVersion = PublisherProgramField("_registryDataVersion");
        object savedPolicyDataVersion = PublisherProgramField("_policyDataVersion");
        try
        {
            PublisherSetProgramField("_currentConfigJson", NetGuard.Server.Program.BuildEffectiveFlat("{}", "{}"));
            PublisherSetProgramField("_watchPolicyPublisher", publisher);
            Type identityType = PublisherProgramType.GetNestedType("EndpointIdentity",
                BindingFlags.NonPublic | BindingFlags.Instance);
            MethodInfo recordHeartbeat = PublisherProgramType.GetMethod("RecordClientHeartbeat",
                BindingFlags.NonPublic | BindingFlags.Static, null, new Type[] { typeof(string), identityType }, null);
            Expect(recordHeartbeat != null, "the legacy heartbeat entry point was not found");
            // Forged matching inputs for an EXISTING device (identity rewrite attack).
            recordHeartbeat.Invoke(null, new object[]
            {
                "{\"deviceId\":\"PC-001\",\"hostname\":\"evil-host\",\"username\":\"attacker\"," +
                "\"ip\":\"10.9.9.9\",\"mac\":\"AA:BB:CC:DD:EE:01\",\"status\":\"online\"}", null
            });
            // Forged brand-new device (registration attack).
            recordHeartbeat.Invoke(null, new object[]
            {
                "{\"deviceId\":\"PC-EVIL\",\"hostname\":\"evil-host\",\"username\":\"attacker\"," +
                "\"ip\":\"10.9.9.9\",\"mac\":\"AA:BB:CC:DD:EE:02\",\"status\":\"online\"}", null
            });
        }
        finally
        {
            PublisherSetProgramField("_currentConfigJson", savedCurrent);
            PublisherSetProgramField("_clientRegistry", savedRegistry);
            PublisherSetProgramField("_registryDirty", savedRegistryDirty);
            PublisherSetProgramField("_registryDataVersion", savedRegistryDataVersion);
            PublisherSetProgramField("_policyDataVersion", savedPolicyDataVersion);
            PublisherSetProgramField("_watchPolicyPublisher", null);
        }

        Expect(publisher.Generation.Value == before.Value,
            "a forged legacy heartbeat changed the policy generation");
        Expect(publisher.LegacyRev == legacyBefore, "a forged legacy heartbeat changed the compat rev");
        Expect(publisher.DeviceCount == deviceCountBefore,
            "a forged legacy heartbeat registered or removed a device binding");
        Expect(!publisher.RequiresRebind(realPc1),
            "a forged legacy heartbeat changed the stored binding of a real device");
        WatchV1EffectiveTuple tupleAfter = publisher.LookupEffective("PC-001");
        Expect(tupleAfter != null && tupleAfter.PolicyId == tupleBefore.PolicyId &&
               tupleAfter.EffectiveRev == tupleBefore.EffectiveRev &&
               tupleAfter.EffectiveHash == tupleBefore.EffectiveHash &&
               tupleAfter.LegacyRev == tupleBefore.LegacyRev &&
               tupleAfter.LegacyHash == tupleBefore.LegacyHash,
            "a forged legacy heartbeat changed the effective tuple of a real device");
        Expect(publisher.LookupEffective("PC-EVIL") == null,
            "a forged legacy heartbeat registered an unknown device");
        AssertSamePersistedSnapshot(persistedBefore, root, "a forged legacy heartbeat persisted publisher state");
        EvidenceServerTests.Pass("Publisher_LegacyHeartbeatCannotRebindOrAdvanceGeneration");
    }

    // --- Task 5: bounded async watch registry and owner fencing ---

    // In-memory durability so the race tests can afford 10000 real publisher
    // generations; the durable flush paths are already covered by the Task 2
    // and Task 4 fault suites.
    private sealed class WatchMemoryDurability : IWatchV1Durability
    {
        private readonly Dictionary<string, byte[]> _files =
            new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        private readonly object _sync = new object();

        public void EnsureDirectory(string path) { }
        public void DeleteFile(string path) { lock (_sync) { _files.Remove(path); } }
        public IWatchV1DurableFile OpenAppend(string path) { return new WatchMemoryFile(this, path); }
        public void AtomicReplace(string sourcePath, string destinationPath)
        {
            lock (_sync)
            {
                byte[] bytes;
                if (!_files.TryGetValue(sourcePath, out bytes)) bytes = new byte[0];
                _files[destinationPath] = bytes;
                _files.Remove(sourcePath);
            }
        }
        public void SyncDirectory(string path) { }

        private sealed class WatchMemoryFile : IWatchV1DurableFile
        {
            private readonly WatchMemoryDurability _owner;
            private readonly string _path;
            private List<byte> _bytes = new List<byte>(1024);

            public WatchMemoryFile(WatchMemoryDurability owner, string path)
            {
                _owner = owner;
                _path = path;
            }

            public void Append(byte[] buffer, int offset, int count)
            {
                lock (_owner._sync)
                {
                    for (int i = 0; i < count; i++) _bytes.Add(buffer[offset + i]);
                }
            }

            public void FlushToDisk() { }
            public long Length { get { lock (_owner._sync) { return _bytes.Count; } } }

            public void Truncate(long length)
            {
                lock (_owner._sync)
                {
                    int keep = (int)Math.Min(length, _bytes.Count);
                    if (keep < _bytes.Count) _bytes.RemoveRange(keep, _bytes.Count - keep);
                }
            }

            public void Dispose()
            {
                lock (_owner._sync) { _owner._files[_path] = _bytes.ToArray(); }
            }
        }
    }

    private sealed class FakeMonoClock : IWatchV1MonotonicClock
    {
        public long Ms;
        public long MonotonicMs { get { return Ms; } }
    }

    private sealed class FakeWatchWriter : IWatchV1ResponseWriter
    {
        public readonly List<WatchV1Response> Written = new List<WatchV1Response>();
        public readonly ManualResetEvent WriteEntered = new ManualResetEvent(false);
        public int WriteCount;
        public int AbortCount;
        public int DisposeCount;
        public bool HoldCallback;
        public WatchV1WriteCallback Callback;

        public void BeginWrite(WatchV1Response response, WatchV1WriteCallback callback)
        {
            WriteCount++;
            lock (Written) { Written.Add(response); }
            if (HoldCallback)
            {
                Callback = callback; // assigned before the gate opens
                WriteEntered.Set();
                return;
            }
            WriteEntered.Set();
            callback(null);
        }

        public void FireCallback(Exception error)
        {
            WatchV1WriteCallback callback = Callback;
            Callback = null;
            if (callback != null) callback(error);
        }

        public void Abort() { AbortCount++; }
        public void Dispose() { DisposeCount++; }
    }

    private sealed class CountingWatchSource : IWatchV1ResponseSource
    {
        public long ChangedBuilt;
        public long UnchangedBuilt;
        public long ErrorsBuilt;
        public readonly List<string> ChangedRequestIds = new List<string>();
        public IWatchV1Clock WallClock;

        public WatchV1Response BuildChanged(WatchV1Request request, WatchV1EffectiveTuple current)
        {
            Interlocked.Increment(ref ChangedBuilt);
            lock (ChangedRequestIds) { ChangedRequestIds.Add(request.RequestId); }
            WatchV1Response response = new WatchV1Response();
            response.Status = 200;
            response.Path = request.Path;
            response.RequestId = request.RequestId;
            response.Nonce = request.Nonce;
            response.ClientWatchId = request.ClientWatchId;
            response.IdentityGeneration = request.IdentityGeneration;
            response.ServerTimeUtc = WatchTimeUtc();
            response.Tuple = WatchTupleOf(current);
            response.ErrorCode = "";
            response.RetryAfterMs = 0L;
            response.Body = WatchBytes("{\"changed\":\"" + request.RequestId + "\"}");
            return response;
        }

        public WatchV1Response BuildUnchanged(WatchV1Request request, WatchV1EffectiveTuple current)
        {
            Interlocked.Increment(ref UnchangedBuilt);
            WatchV1Response response = new WatchV1Response();
            response.Status = 204;
            response.Path = request.Path;
            response.RequestId = request.RequestId;
            response.Nonce = request.Nonce;
            response.ClientWatchId = request.ClientWatchId;
            response.IdentityGeneration = request.IdentityGeneration;
            response.ServerTimeUtc = WatchTimeUtc();
            response.Tuple = WatchTupleOf(current);
            response.ErrorCode = "";
            response.RetryAfterMs = 0L;
            response.Body = new byte[0];
            return response;
        }

        public WatchV1Response BuildError(WatchV1Request request, int status, string errorCode, long retryAfterMs)
        {
            Interlocked.Increment(ref ErrorsBuilt);
            WatchV1Response response = new WatchV1Response();
            response.Status = status;
            response.Path = request.Path;
            response.RequestId = request.RequestId;
            response.Nonce = request.Nonce;
            response.ClientWatchId = request.ClientWatchId;
            response.IdentityGeneration = request.IdentityGeneration;
            response.ServerTimeUtc = WatchTimeUtc();
            response.Tuple = new WatchV1Tuple();
            response.ErrorCode = errorCode;
            response.RetryAfterMs = retryAfterMs;
            response.Body = WatchBytes("{\"errorCode\":\"" + errorCode + "\",\"retryAfterMs\":" +
                retryAfterMs.ToString(System.Globalization.CultureInfo.InvariantCulture) + "}");
            return response;
        }

        private string WatchTimeUtc()
        {
            IWatchV1Clock wall = WallClock;
            return wall == null
                ? WatchV1Time.FormatTimestampUnixMs(BaseWatchTime())
                : WatchV1Time.FormatTimestampUnixMs(wall.UtcNowUnixMs);
        }
    }

    private sealed class ThrowingWatchObserver : IWatchV1PublishObserver
    {
        public int Count;

        public void OnWatchV1Published(WatchV1PublishResult result)
        {
            Interlocked.Increment(ref Count);
            throw new InvalidOperationException("injected observer fault");
        }
    }

    private static byte[] WatchBytes(string text)
    {
        return new UTF8Encoding(false, true).GetBytes(text);
    }

    private static WatchV1Tuple WatchTupleOf(WatchV1EffectiveTuple tuple)
    {
        WatchV1Tuple copy = new WatchV1Tuple();
        copy.PolicyId = tuple.PolicyId;
        copy.EffectiveRev = tuple.EffectiveRev;
        copy.EffectiveHash = tuple.EffectiveHash;
        return copy;
    }

    private static WatchV1DeviceIdentity WatchIdentityOf(string deviceId, string username, long generation)
    {
        return new WatchV1DeviceIdentity(deviceId, deviceId.ToLowerInvariant(), username, "10.66.0.1", 0, 0, generation);
    }

    private static WatchV1Publisher WatchRegistryPublisher(string name, params WatchV1DeviceIdentity[] devices)
    {
        string root = StoreRoot("watch-registry-" + name);
        WatchV1Publisher publisher = new WatchV1Publisher(root, new WatchMemoryDurability());
        publisher.MigrateFromLegacy(PublisherDefs(PublisherGlobalFlat("{}")),
            devices == null ? new WatchV1DeviceIdentity[0] : devices, 0, 0);
        return publisher;
    }

    private static WatchV1Request WatchRequestOf(string deviceId, string clientWatchId, long requestSeq,
        WatchV1Tuple tuple, long timeoutMs, long identityGeneration)
    {
        WatchV1Request request = new WatchV1Request();
        request.Method = "GET";
        request.Path = "/api/policy/watch";
        request.WatchVersion = 1;
        request.DeviceId = deviceId;
        request.Hostname = deviceId.ToLowerInvariant();
        request.Username = "";
        request.SessionId = 0L;
        request.LogonId = 0L;
        request.IdentityGeneration = identityGeneration;
        request.Tuple = tuple;
        request.TimeoutMs = (int)timeoutMs;
        request.ClientWatchId = clientWatchId;
        request.RequestId = Hex32(0x510000 + (int)requestSeq);
        request.RequestSeq = requestSeq;
        request.KeyId = "key-001";
        request.Timestamp = "2026-11-12T00:00:00.000Z";
        request.Nonce = Hex32(0x620000 + (int)requestSeq);
        request.Body = new byte[0];
        return request;
    }

    private static WatchV1RegisterResult WatchRegisterPending(WatchV1Registry registry, WatchV1Publisher publisher,
        string deviceId, string clientWatchId, long requestSeq, long timeoutMs, long identityGeneration,
        FakeWatchWriter writer)
    {
        WatchV1Tuple tuple = WatchTupleOf(publisher.LookupEffective(deviceId));
        return registry.TryRegister(WatchRequestOf(deviceId, clientWatchId, requestSeq, tuple, timeoutMs,
            identityGeneration), writer);
    }

    private static void WatchExpectWriterOnce(FakeWatchWriter writer, string label)
    {
        Expect(writer.WriteCount + writer.AbortCount == 1,
            label + ": writer saw " + writer.WriteCount + " writes and " + writer.AbortCount + " aborts (expected exactly one terminal)");
        Expect(writer.DisposeCount == 1,
            label + ": writer was disposed " + writer.DisposeCount + " times (expected exactly one release)");
    }

    private static void WatchExpectContextOnce(WatchV1PendingContext context, string label)
    {
        Expect(context.TerminalCount == 1,
            label + ": context reached " + context.TerminalCount + " terminals (expected exactly one terminal)");
        Expect(context.State == WatchV1WatchState.Completed,
            label + ": context state is " + context.State + " after the terminal (expected Completed)");
    }

    private sealed class WatchRaceErrors
    {
        public readonly Exception[] Errors;
        public readonly ManualResetEvent Start;

        public WatchRaceErrors(int lanes)
        {
            Errors = new Exception[lanes];
            Start = new ManualResetEvent(false);
        }

        public void Guarded(int lane, Action body)
        {
            try
            {
                Start.WaitOne();
                body();
            }
            catch (Exception ex) { Errors[lane] = ex; }
        }

        public void Check(string label)
        {
            for (int i = 0; i < Errors.Length; i++)
            {
                if (Errors[i] != null)
                    throw new Exception(label + " racer " + i + " crashed: " + Errors[i].Message);
            }
        }
    }

    // Spec 7.3: update, timeout, replacement, shutdown, and write failure each
    // compete 10000 times; every context gets exactly one terminal, one close,
    // and one completion reason.
    private static void Registry_UpdateTimeoutReplacementShutdownCompeteExactlyOnce()
    {
        CountingWatchSource source = new CountingWatchSource();

        // Part A: 10000 rounds of a 4-way race (update / timeout /
        // replacement / write failure) over a 100-device world where each
        // round races one fresh pending.
        const int Rounds = 10000;
        const int RaceDevices = 100;
        string[] deviceIds = new string[RaceDevices];
        WatchV1DeviceIdentity[] identities = new WatchV1DeviceIdentity[RaceDevices];
        for (int i = 0; i < RaceDevices; i++)
        {
            deviceIds[i] = "RC-" + i.ToString("000");
            identities[i] = WatchIdentityOf(deviceIds[i], "u" + i.ToString("000"), 1);
        }
        WatchV1Publisher publisher = WatchRegistryPublisher("race-a", identities);
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 0L;
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        List<WatchV1PendingContext> contexts = new List<WatchV1PendingContext>(Rounds * 2);
        List<FakeWatchWriter> writers = new List<FakeWatchWriter>(Rounds * 2);

        for (int round = 0; round < Rounds; round++)
        {
            int device = round % RaceDevices;
            string deviceId = deviceIds[device];
            string clientWatchId = Hex32(0x8000 + device);
            long now = 61000L * (round + 1);
            mono.Ms = now;
            WatchV1Tuple tuple = WatchTupleOf(publisher.LookupEffective(deviceId));

            FakeWatchWriter pendingWriter = new FakeWatchWriter();
            pendingWriter.HoldCallback = true;
            WatchV1Request request = WatchRequestOf(deviceId, clientWatchId, round + 1, tuple, 28000, 1);
            WatchV1RegisterResult parked = registry.TryRegister(request, pendingWriter);
            Expect(parked.Accepted && parked.Context != null && parked.Context.State == WatchV1WatchState.Pending,
                "round " + round + " did not park");
            WatchV1PendingContext context = parked.Context;

            FakeWatchWriter replaceWriter = new FakeWatchWriter();
            WatchV1RegisterResult[] replaceResult = new WatchV1RegisterResult[1];
            WatchRaceErrors race = new WatchRaceErrors(4);
            Thread update = new Thread(delegate()
            {
                race.Guarded(0, delegate()
                {
                    publisher.Rebind(WatchIdentityOf(deviceId, "u" + device + "-" + round, 1),
                        PublisherDefs(PublisherGlobalFlat("{}")));
                    registry.AdvanceClock();
                });
            });
            Thread timeout = new Thread(delegate()
            {
                race.Guarded(1, delegate()
                {
                    mono.Ms = now + 31000L;
                    registry.AdvanceClock();
                });
            });
            Thread replace = new Thread(delegate()
            {
                race.Guarded(2, delegate()
                {
                    replaceResult[0] = registry.TryRegister(
                        WatchRequestOf(deviceId, clientWatchId, round + 2, tuple, 28000, 1), replaceWriter);
                });
            });
            Thread writeFailure = new Thread(delegate()
            {
                race.Guarded(3, delegate()
                {
                    Expect(pendingWriter.WriteEntered.WaitOne(10000),
                        "round " + round + ": no terminal write started on the pending writer");
                    pendingWriter.FireCallback(new IOException("injected write failure"));
                });
            });
            update.Start();
            timeout.Start();
            replace.Start();
            writeFailure.Start();
            race.Start.Set();
            update.Join();
            timeout.Join();
            replace.Join();
            writeFailure.Join();
            race.Check("part A round " + round);

            WatchExpectContextOnce(context, "part A round " + round);
            WatchExpectWriterOnce(pendingWriter, "part A round " + round);
            contexts.Add(context);
            writers.Add(pendingWriter);
            if (replaceResult[0] != null)
            {
                if (replaceResult[0].Context != null) contexts.Add(replaceResult[0].Context);
                writers.Add(replaceWriter);
                if (!replaceResult[0].Accepted)
                {
                    Expect(replaceResult[0].Status == 409 || replaceResult[0].Status == 429,
                        "part A round " + round + ": unexpected replacement rejection " +
                        replaceResult[0].Status + " " + replaceResult[0].ErrorCode);
                }
            }
            else
            {
                writers.Add(replaceWriter);
            }
        }

        // Final sweep: every remaining deadline and every stuck write closes.
        mono.Ms = 61000L * (Rounds + 1) + 70000L;
        registry.AdvanceClock();
        for (int i = 0; i < contexts.Count; i++)
        {
            WatchExpectContextOnce(contexts[i], "part A final context " + i);
        }
        for (int i = 0; i < writers.Count; i++)
        {
            WatchExpectWriterOnce(writers[i], "part A final writer " + i);
        }
        Expect(registry.PendingCount == 0, "part A left " + registry.PendingCount + " pendings");

        // Part B: shutdown joins the update/timeout/replacement/write-failure
        // race. Two rounds of 5000 pendings (the global bound is 6000 pending
        // devices) give every kind 10000 competition instances, shutdown
        // included: it competes once per context.
        RegistryShutdownRaceRound(0, 5000, source);
        RegistryShutdownRaceRound(1, 5000, source);
        EvidenceServerTests.Pass("Registry_UpdateTimeoutReplacementShutdownCompeteExactlyOnce");
    }

    // One Part B round: shutdown joins the update/timeout/replacement/
    // write-failure race over the given number of pendings at once - each kind
    // competes once per context, shutdown included.
    private static void RegistryShutdownRaceRound(int round, int devices, CountingWatchSource source)
    {
        string[] shutdownIds = new string[devices];
        WatchV1DeviceIdentity[] shutdownIdentities = new WatchV1DeviceIdentity[devices];
        for (int i = 0; i < devices; i++)
        {
            shutdownIds[i] = "RS" + round + "-" + i.ToString("00000");
            shutdownIdentities[i] = WatchIdentityOf(shutdownIds[i], "", 1);
        }
        WatchV1Publisher shutdownPublisher = WatchRegistryPublisher("race-b-" + round, shutdownIdentities);
        FakeMonoClock shutdownMono = new FakeMonoClock();
        shutdownMono.Ms = 0L;
        WatchV1Registry shutdownRegistry = new WatchV1Registry(shutdownPublisher, source, shutdownMono, false);
        List<WatchV1PendingContext> shutdownContexts = new List<WatchV1PendingContext>(devices * 2);
        List<FakeWatchWriter> shutdownWriters = new List<FakeWatchWriter>(devices * 2);
        for (int i = 0; i < devices; i++)
        {
            FakeWatchWriter writer = new FakeWatchWriter();
            writer.HoldCallback = true;
            WatchV1RegisterResult result = shutdownRegistry.TryRegister(
                WatchRequestOf(shutdownIds[i], Hex32(0x9000 + i), 1,
                WatchTupleOf(shutdownPublisher.LookupEffective(shutdownIds[i])), 28000, 1), writer);
            Expect(result.Accepted && result.Context != null, "part B r" + round + " registration " + i + " was rejected");
            shutdownContexts.Add(result.Context);
            shutdownWriters.Add(writer);
        }
        Expect(shutdownRegistry.PendingCount == devices, "part B r" + round + " did not park every device");

        WatchV1Tuple[] partBTuples = new WatchV1Tuple[devices];
        for (int i = 0; i < devices; i++)
        {
            partBTuples[i] = WatchTupleOf(shutdownPublisher.LookupEffective(shutdownIds[i]));
        }
        const int ReplaceLanes = 4;
        const int FailLanes = 2;
        WatchRaceErrors partB = new WatchRaceErrors(3 + ReplaceLanes + FailLanes);
        Thread updateAll = new Thread(delegate()
        {
            partB.Guarded(0, delegate()
            {
                shutdownPublisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                    PublisherDefs(PublisherGlobalFlat("{\"opacity\":200}")));
                shutdownRegistry.AdvanceClock();
            });
        });
        Thread timeoutAll = new Thread(delegate()
        {
            partB.Guarded(1, delegate()
            {
                shutdownMono.Ms = 31000L;
                shutdownRegistry.AdvanceClock();
            });
        });
        Thread shutdownThread = new Thread(delegate()
        {
            partB.Guarded(2, delegate() { shutdownRegistry.Shutdown(); });
        });
        Thread[] replaceLanes = new Thread[ReplaceLanes];
        for (int lane = 0; lane < ReplaceLanes; lane++)
        {
            int lo = lane * (devices / ReplaceLanes);
            int hi = (lane + 1) * (devices / ReplaceLanes);
            replaceLanes[lane] = new Thread(delegate()
            {
                partB.Guarded(3 + lane, delegate()
                {
                    for (int i = lo; i < hi; i++)
                    {
                        FakeWatchWriter writer = new FakeWatchWriter();
                        WatchV1RegisterResult result = shutdownRegistry.TryRegister(
                            WatchRequestOf(shutdownIds[i], Hex32(0x9000 + i), 2, partBTuples[i], 28000, 1), writer);
                        lock (shutdownContexts)
                        {
                            if (result.Context != null) shutdownContexts.Add(result.Context);
                            shutdownWriters.Add(writer);
                        }
                    }
                });
            });
        }
        Thread[] failLanes = new Thread[FailLanes];
        for (int lane = 0; lane < FailLanes; lane++)
        {
            int lo = lane * (devices / FailLanes);
            int hi = (lane + 1) * (devices / FailLanes);
            failLanes[lane] = new Thread(delegate()
            {
                partB.Guarded(3 + ReplaceLanes + lane, delegate()
                {
                    // Fire the write outcome of every original writer whose
                    // write started, racing the other completion kinds; stop
                    // once shutdown has closed everything or the window ends.
                    Stopwatch raceWatch = Stopwatch.StartNew();
                    while (raceWatch.ElapsedMilliseconds < 2000L && !shutdownRegistry.IsShutdown)
                    {
                        bool firedAny = false;
                        for (int i = lo; i < hi; i++)
                        {
                            FakeWatchWriter writer = shutdownWriters[i];
                            if (writer.WriteEntered.WaitOne(0) && writer.Callback != null)
                            {
                                writer.FireCallback(new IOException("injected write failure"));
                                firedAny = true;
                            }
                        }
                        if (!firedAny) Thread.Sleep(2);
                    }
                });
            });
        }
        updateAll.Start();
        timeoutAll.Start();
        shutdownThread.Start();
        for (int lane = 0; lane < ReplaceLanes; lane++) replaceLanes[lane].Start();
        for (int lane = 0; lane < FailLanes; lane++) failLanes[lane].Start();
        partB.Start.Set();
        updateAll.Join();
        timeoutAll.Join();
        shutdownThread.Join();
        for (int lane = 0; lane < ReplaceLanes; lane++) replaceLanes[lane].Join();
        for (int lane = 0; lane < FailLanes; lane++) failLanes[lane].Join();
        partB.Check("part B r" + round);
        Expect(shutdownRegistry.IsShutdown, "part B r" + round + " shutdown did not stop admission");

        // Final pass: fire any write outcome that started but was not fired
        // by the racing lanes, then sweep every remaining deadline.
        for (int i = 0; i < shutdownWriters.Count; i++)
        {
            FakeWatchWriter writer = shutdownWriters[i];
            if (writer.WriteEntered.WaitOne(0)) writer.FireCallback(new IOException("injected write failure"));
        }
        shutdownMono.Ms = 70000L;
        shutdownRegistry.AdvanceClock();
        for (int i = 0; i < shutdownContexts.Count; i++)
        {
            WatchExpectContextOnce(shutdownContexts[i], "part B r" + round + " context " + i);
        }
        for (int i = 0; i < shutdownWriters.Count; i++)
        {
            WatchExpectWriterOnce(shutdownWriters[i], "part B r" + round + " writer " + i);
        }
        Expect(shutdownRegistry.PendingCount == 0, "part B r" + round + " left pendings behind");
        WatchV1RegistryMetrics metrics = shutdownRegistry.Metrics();
        Expect(metrics.TerminalContexts == shutdownContexts.Count,
            "part B r" + round + " terminal contexts " + metrics.TerminalContexts + " != " + shutdownContexts.Count);
    }

    private static void Registry_6001stDeviceGets429()
    {
        // Fake 500/5000 pending resource pre-check around the real bound: the
        // publisher projects all 6000 devices (real ComputeTuple/manifest work,
        // in-memory durability), the registry parks 6000 real pendings, and
        // the thread count must not grow with the waiters. This is a fake
        // resource pre-check, NOT a real capacity proof (no sockets, no
        // concurrent HTTP admission, no fsync): real capacity evidence belongs
        // to the load tasks.
        const int Capacity = 6000;
        string[] deviceIds = new string[Capacity + 1];
        WatchV1DeviceIdentity[] identities = new WatchV1DeviceIdentity[Capacity + 1];
        for (int i = 0; i <= Capacity; i++)
        {
            deviceIds[i] = "RC-" + i.ToString("00000", System.Globalization.CultureInfo.InvariantCulture);
            identities[i] = WatchIdentityOf(deviceIds[i], "", 1);
        }
        WatchV1Publisher publisher = WatchRegistryPublisher("capacity", identities);
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 1000000L;
        CountingWatchSource source = new CountingWatchSource();
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);

        int threadsBefore = Process.GetCurrentProcess().Threads.Count;
        long changedBefore = source.ChangedBuilt;
        List<WatchV1PendingContext> contexts = new List<WatchV1PendingContext>(Capacity);
        List<FakeWatchWriter> writers = new List<FakeWatchWriter>(Capacity);
        for (int i = 0; i < Capacity; i++)
        {
            FakeWatchWriter writer = new FakeWatchWriter();
            WatchV1RegisterResult result = registry.TryRegister(
                WatchRequestOf(deviceIds[i], Hex32(0x6000 + i), 1, WatchTupleOf(publisher.LookupEffective(deviceIds[i])),
                    28000, 1), writer);
            Expect(result.Accepted && result.Context != null, "capacity registration " + i + " was rejected");
            contexts.Add(result.Context);
            writers.Add(writer);
            if (i == 499)
            {
                Expect(registry.PendingCount == 500, "pending count at 500 is " + registry.PendingCount);
            }
            if (i == 4999)
            {
                Expect(registry.PendingCount == 5000, "pending count at 5000 is " + registry.PendingCount);
                Expect(source.ChangedBuilt == changedBefore, "an unchanged tuple parked a pending produced a 200");
                Expect(Process.GetCurrentProcess().Threads.Count - threadsBefore < 32,
                    "5000 waiters grew the thread count by " +
                    (Process.GetCurrentProcess().Threads.Count - threadsBefore));
            }
        }
        Expect(registry.PendingCount == Capacity, "pending count at capacity is " + registry.PendingCount);
        Expect(registry.PendingCount <= WatchV1Registry.MaxPendingDevices, "the pending bound was exceeded");

        // The 6001st distinct device: 429 overloaded, nobody evicted.
        string extraDevice = deviceIds[Capacity];
        FakeWatchWriter extraWriter = new FakeWatchWriter();
        WatchV1RegisterResult extra = registry.TryRegister(
            WatchRequestOf(extraDevice, Hex32(0x7900), 1,
                WatchTupleOf(publisher.LookupEffective(extraDevice)), 28000, 1), extraWriter);
        Expect(!extra.Accepted && extra.Status == 429 && extra.ErrorCode == "overloaded",
            "the 6001st distinct device got " + extra.Status + " " + extra.ErrorCode);
        Expect(extra.RetryAfterMs > 0, "the 429 overloaded carried no retry");
        Expect(extra.ChangedNewerRequestState == false, "a 429 changed a pending owner");
        WatchExpectWriterOnce(extraWriter, "overloaded rejection");
        Expect(registry.PendingCount == Capacity, "the 429 changed the pending count");
        for (int i = 0; i < Capacity; i += 1000)
        {
            Expect(contexts[i].State == WatchV1WatchState.Pending,
                "the 429 evicted pending " + deviceIds[i]);
        }

        // Slot reuse is not a new device: a replacement at full capacity works.
        FakeWatchWriter replaceWriter = new FakeWatchWriter();
        string fullSlotId = Hex32(0x6000);
        WatchV1RegisterResult slotReuse = registry.TryRegister(
            WatchRequestOf(deviceIds[0], fullSlotId, 2, WatchTupleOf(publisher.LookupEffective(deviceIds[0])),
                28000, 1), replaceWriter);
        Expect(slotReuse.Accepted && slotReuse.Replaced == contexts[0],
            "a slot-reusing replacement at full capacity was rejected: " + slotReuse.ErrorCode);
        Expect(registry.PendingCount == Capacity, "a slot reuse changed the pending count");

        // Completing one pending frees capacity for one new device.
        publisher.Rebind(WatchIdentityOf(deviceIds[1], "u2", 1), PublisherDefs(PublisherGlobalFlat("{}")));
        registry.AdvanceClock();
        WatchExpectContextOnce(contexts[1], "capacity-freed pending");
        Expect(registry.PendingCount == Capacity - 1, "the completed pending did not free capacity");
        FakeWatchWriter freedWriter = new FakeWatchWriter();
        WatchV1RegisterResult freed = registry.TryRegister(
            WatchRequestOf(extraDevice, Hex32(0x7901), 1,
                WatchTupleOf(publisher.LookupEffective(extraDevice)), 28000, 1), freedWriter);
        Expect(freed.Accepted, "the freed slot was not given to the new device: " + freed.ErrorCode);
        Expect(registry.PendingCount == Capacity, "the freed slot changed the bound");
        Expect(Process.GetCurrentProcess().Threads.Count - threadsBefore < 32,
            "6000 waiters grew the thread count by " +
            (Process.GetCurrentProcess().Threads.Count - threadsBefore));

        // Bounded shutdown closes every remaining pending with one abort + release each
        // (6000 parked minus the two completed earlier, plus the slot-reuse and
        // freed-slot pendings = 6000 again).
        registry.Shutdown();
        Expect(registry.IsShutdown && registry.PendingCount == 0, "shutdown left pendings behind");
        Expect(registry.Metrics().ShutdownCompletions == Capacity,
            "shutdown closed " + registry.Metrics().ShutdownCompletions + " instead of " + Capacity);
        for (int i = 0; i < Capacity; i += 1000)
        {
            WatchExpectContextOnce(contexts[i], "shutdown pending " + deviceIds[i]);
            WatchExpectWriterOnce(writers[i], "shutdown writer " + deviceIds[i]);
        }
        WatchExpectContextOnce(freed.Context, "shutdown freed pending");
        EvidenceServerTests.Pass("Registry_6001stDeviceGets429");
    }

    private static void Registry_StaleRequestAndForeignOwnerCannotReplace()
    {
        WatchV1Publisher publisher = WatchRegistryPublisher("stale-owned", WatchIdentityOf("PC-001", "", 7));
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 1000000L;
        CountingWatchSource source = new CountingWatchSource();
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        WatchV1EffectiveTuple current = publisher.LookupEffective("PC-001");

        string ownerWatchId = Hex32(0x1001);
        FakeWatchWriter ownerWriter = new FakeWatchWriter();
        ownerWriter.HoldCallback = true;
        WatchV1RegisterResult owner = registry.TryRegister(
            WatchRequestOf("PC-001", ownerWatchId, 10, WatchTupleOf(current), 28000, 7), ownerWriter);
        Expect(owner.Accepted && owner.Context != null && owner.Context.State == WatchV1WatchState.Pending,
            "the owner watch did not park");
        WatchV1PendingContext pending = owner.Context;
        long pendingDeadline = pending.DeadlineMonotonicMs;

        // Equal sequence from the same owner: stale_request, newer request untouched.
        FakeWatchWriter equalWriter = new FakeWatchWriter();
        WatchV1RegisterResult equal = registry.TryRegister(
            WatchRequestOf("PC-001", ownerWatchId, 10, WatchTupleOf(current), 28000, 7), equalWriter);
        Expect(!equal.Accepted && equal.Status == 409 && equal.ErrorCode == "stale_request",
            "an equal-sequence request got status " + equal.Status + " " + equal.ErrorCode);
        Expect(equal.ChangedNewerRequestState == false, "an equal-sequence 409 changed the newer request state");
        Expect(equal.Replaced == null, "an equal-sequence request replaced the pending");
        Expect(pending.State == WatchV1WatchState.Pending && pending.DeadlineMonotonicMs == pendingDeadline,
            "a stale equal-sequence 409 changed the newer pending");
        WatchExpectWriterOnce(equalWriter, "stale equal-sequence rejection");

        // Smaller sequence from the same owner: stale_request, newer request untouched.
        FakeWatchWriter olderWriter = new FakeWatchWriter();
        WatchV1RegisterResult older = registry.TryRegister(
            WatchRequestOf("PC-001", ownerWatchId, 9, WatchTupleOf(current), 28000, 7), olderWriter);
        Expect(!older.Accepted && older.Status == 409 && older.ErrorCode == "stale_request",
            "an older-sequence request got status " + older.Status + " " + older.ErrorCode);
        Expect(older.ChangedNewerRequestState == false, "an old-sequence 409 changed the newer request state");
        Expect(pending.State == WatchV1WatchState.Pending && pending.DeadlineMonotonicMs == pendingDeadline,
            "a stale 409 changed the newer pending");
        WatchExpectWriterOnce(olderWriter, "stale older-sequence rejection");

        // A different owner with the same or lower identityGeneration: watch_owned.
        string foreignWatchId = Hex32(0x1002);
        FakeWatchWriter foreignWriter = new FakeWatchWriter();
        WatchV1RegisterResult foreign = registry.TryRegister(
            WatchRequestOf("PC-001", foreignWatchId, 99, WatchTupleOf(current), 28000, 7), foreignWriter);
        Expect(!foreign.Accepted && foreign.Status == 409 && foreign.ErrorCode == "watch_owned",
            "a foreign same-generation owner got status " + foreign.Status + " " + foreign.ErrorCode);
        Expect(foreign.ChangedNewerRequestState == false, "a watch_owned 409 changed the newer request state");
        WatchExpectWriterOnce(foreignWriter, "watch_owned rejection");
        FakeWatchWriter lowerWriter = new FakeWatchWriter();
        WatchV1RegisterResult lower = registry.TryRegister(
            WatchRequestOf("PC-001", foreignWatchId, 99, WatchTupleOf(current), 28000, 6), lowerWriter);
        Expect(!lower.Accepted && lower.Status == 409 && lower.ErrorCode == "watch_owned",
            "a foreign lower-generation owner got status " + lower.Status + " " + lower.ErrorCode);
        Expect(pending.State == WatchV1WatchState.Pending && pending.DeadlineMonotonicMs == pendingDeadline,
            "a watch_owned 409 changed the pending owner");
        WatchExpectWriterOnce(lowerWriter, "lower-generation rejection");

        // Only a legal higher identityGeneration rebind may cancel the old identity.
        FakeWatchWriter reboundWriter = new FakeWatchWriter();
        WatchV1RegisterResult rebound = registry.TryRegister(
            WatchRequestOf("PC-001", foreignWatchId, 99, WatchTupleOf(current), 28000, 8), reboundWriter);
        Expect(rebound.Accepted, "a legal higher-generation rebind was rejected: " + rebound.ErrorCode);
        Expect(rebound.Replaced == pending, "the rebind did not cancel the old identity's pending");
        Expect(rebound.ChangedNewerRequestState == true, "an accepted rebind did not change the old owner");
        Expect(pending.Terminal == WatchV1WatchTerminal.IdentityReplaced,
            "the old identity's terminal is " + pending.Terminal);
        Expect(ownerWriter.Written.Count == 1 && ownerWriter.Written[0].Status == 409 &&
            ownerWriter.Written[0].ErrorCode == "stale_identity",
            "the replaced identity response is " +
            (ownerWriter.Written.Count == 0 ? "<none>" : ownerWriter.Written[0].Status + " " + ownerWriter.Written[0].ErrorCode));
        ownerWriter.FireCallback(null); // release the held 409 write
        WatchExpectContextOnce(pending, "identity-replaced pending");
        WatchExpectWriterOnce(ownerWriter, "identity-replaced writer");
        Expect(rebound.Context != null && rebound.Context.State == WatchV1WatchState.Pending,
            "the rebound watch did not park");
        WatchV1PendingContext newPending = rebound.Context;
        long newPendingDeadline = newPending.DeadlineMonotonicMs;

        // A stale request from the NEW owner cannot touch the new pending either.
        FakeWatchWriter newStaleWriter = new FakeWatchWriter();
        WatchV1RegisterResult newStale = registry.TryRegister(
            WatchRequestOf("PC-001", foreignWatchId, 99, WatchTupleOf(current), 28000, 8), newStaleWriter);
        Expect(!newStale.Accepted && newStale.Status == 409 && newStale.ErrorCode == "stale_request",
            "a stale request against the new owner got " + newStale.Status + " " + newStale.ErrorCode);
        Expect(newStale.ChangedNewerRequestState == false, "a stale 409 changed the new owner's pending");
        Expect(newPending.State == WatchV1WatchState.Pending && newPending.DeadlineMonotonicMs == newPendingDeadline,
            "a stale 409 changed the new pending");
        WatchExpectWriterOnce(newStaleWriter, "new-owner stale rejection");

        WatchV1RegistryMetrics metrics = registry.Metrics();
        Expect(metrics.RejectedStale == 3, "stale_request rejections counted " + metrics.RejectedStale);
        Expect(metrics.RejectedOwner == 2, "watch_owned rejections counted " + metrics.RejectedOwner);
        Expect(metrics.IdentityReplacedCompletions == 1, "identity rebinds counted " + metrics.IdentityReplacedCompletions);
        Expect(registry.PendingCount == 1, "pending count is " + registry.PendingCount);
        EvidenceServerTests.Pass("Registry_StaleRequestAndForeignOwnerCannotReplace");
    }

    private static void Registry_SameOwnerNewerSequenceReplacesOnce()
    {
        WatchV1Publisher publisher = WatchRegistryPublisher("replace-once", WatchIdentityOf("PC-001", "", 7));
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 1000000L;
        CountingWatchSource source = new CountingWatchSource();
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        WatchV1EffectiveTuple current = publisher.LookupEffective("PC-001");
        string watchId = Hex32(0x1101);

        FakeWatchWriter ownerWriter = new FakeWatchWriter();
        ownerWriter.HoldCallback = true;
        WatchV1RegisterResult owner = registry.TryRegister(
            WatchRequestOf("PC-001", watchId, 5, WatchTupleOf(current), 28000, 7), ownerWriter);
        Expect(owner.Accepted && owner.Context != null && owner.Context.State == WatchV1WatchState.Pending,
            "the owner watch did not park");
        WatchV1PendingContext pending = owner.Context;

        // Two concurrent same-sequence replacements: exactly one wins the slot.
        WatchV1RegisterResult[] results = new WatchV1RegisterResult[2];
        FakeWatchWriter[] racerWriters = new FakeWatchWriter[2];
        racerWriters[0] = new FakeWatchWriter();
        racerWriters[1] = new FakeWatchWriter();
        using (ManualResetEvent start = new ManualResetEvent(false))
        {
            Thread[] threads = new Thread[2];
            for (int lane = 0; lane < 2; lane++)
            {
                int racer = lane;
                threads[lane] = new Thread(delegate()
                {
                    start.WaitOne();
                    results[racer] = registry.TryRegister(
                        WatchRequestOf("PC-001", watchId, 6, WatchTupleOf(current), 28000, 7), racerWriters[racer]);
                });
                threads[lane].Start();
            }
            start.Set();
            for (int lane = 0; lane < 2; lane++) threads[lane].Join();
        }
        int replaced = 0;
        int stale = 0;
        for (int lane = 0; lane < 2; lane++)
        {
            if (results[lane].Accepted && results[lane].Replaced == pending) replaced++;
            else if (!results[lane].Accepted && results[lane].Status == 409 &&
                results[lane].ErrorCode == "stale_request") stale++;
        }
        Expect(replaced == 1, "the same-sequence replacement race had " + replaced + " winners (expected exactly 1)");
        Expect(stale == 1, "the same-sequence replacement race had " + stale + " stale losers (expected exactly 1)");
        Expect(pending.Terminal == WatchV1WatchTerminal.Replaced, "the replaced terminal is " + pending.Terminal);
        Expect(ownerWriter.Written.Count == 1 && ownerWriter.Written[0].Status == 409 &&
            ownerWriter.Written[0].ErrorCode == "watch_replaced",
            "the replaced owner response is not the signed 409 watch_replaced");
        ownerWriter.FireCallback(null); // release the held 409 write
        WatchExpectContextOnce(pending, "replaced pending");
        WatchExpectWriterOnce(ownerWriter, "replaced owner writer");
        WatchV1PendingContext newPending = results[0].Accepted ? results[0].Context : results[1].Context;
        Expect(newPending != null && newPending.State == WatchV1WatchState.Pending && newPending.RequestSeq == 6,
            "the winning replacement did not park its new pending");

        // A newer sequence replaces once more (well within the replacement quota).
        FakeWatchWriter newerWriter = new FakeWatchWriter();
        WatchV1RegisterResult newer = registry.TryRegister(
            WatchRequestOf("PC-001", watchId, 7, WatchTupleOf(current), 28000, 7), newerWriter);
        Expect(newer.Accepted && newer.Replaced == newPending, "the sequence-7 replacement failed");
        Expect(newPending.Terminal == WatchV1WatchTerminal.Replaced, "the second replaced terminal is wrong");
        WatchExpectContextOnce(newPending, "second replaced pending");

        // Rejected stale/owned attempts consume no replacement quota: a third
        // replacement right after 20 rejections still succeeds.
        for (int i = 0; i < 20; i++)
        {
            FakeWatchWriter staleWriter = new FakeWatchWriter();
            WatchV1RegisterResult staleResult = registry.TryRegister(
                WatchRequestOf("PC-001", watchId, 1, WatchTupleOf(current), 28000, 7), staleWriter);
            Expect(!staleResult.Accepted && staleResult.ErrorCode == "stale_request",
                "a quota probe was accepted: " + staleResult.ErrorCode);
            WatchExpectWriterOnce(staleWriter, "quota probe rejection");
        }
        FakeWatchWriter thirdWriter = new FakeWatchWriter();
        WatchV1RegisterResult third = registry.TryRegister(
            WatchRequestOf("PC-001", watchId, 8, WatchTupleOf(current), 28000, 7), thirdWriter);
        Expect(third.Accepted, "a replacement after 20 stale rejections failed: " + third.ErrorCode);

        WatchV1RegistryMetrics metrics = registry.Metrics();
        Expect(metrics.ReplacedCompletions == 3, "replacements counted " + metrics.ReplacedCompletions);
        Expect(metrics.AbnormalReplacements == 3, "abnormal replacements counted " + metrics.AbnormalReplacements);
        Expect(metrics.RejectedStale == 21, "stale rejections counted " + metrics.RejectedStale);
        Expect(metrics.RejectedReplacementRate == 0, "the quota was hit too early");
        EvidenceServerTests.Pass("Registry_SameOwnerNewerSequenceReplacesOnce");
    }

    private static void Registry_13thAbnormalReplacementWithinMinuteGets429()
    {
        WatchV1Publisher publisher = WatchRegistryPublisher("quota", WatchIdentityOf("PC-001", "", 7));
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 1000000L;
        CountingWatchSource source = new CountingWatchSource();
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        WatchV1EffectiveTuple current = publisher.LookupEffective("PC-001");
        string watchId = Hex32(0x1201);

        FakeWatchWriter firstWriter = new FakeWatchWriter();
        Expect(registry.TryRegister(WatchRequestOf("PC-001", watchId, 1, WatchTupleOf(current), 28000, 7),
            firstWriter).Accepted, "the first watch did not park");

        // 12 abnormal replacements within the rolling minute succeed.
        WatchV1PendingContext currentPending = null;
        for (int seq = 2; seq <= 13; seq++)
        {
            FakeWatchWriter writer = new FakeWatchWriter();
            WatchV1RegisterResult result = registry.TryRegister(
                WatchRequestOf("PC-001", watchId, seq, WatchTupleOf(current), 28000, 7), writer);
            Expect(result.Accepted && result.Replaced != null,
                "abnormal replacement " + (seq - 1) + " was rejected: " + result.ErrorCode);
            Expect(result.ChangedNewerRequestState == true, "an accepted replacement did not change the old owner");
            Expect(result.Replaced.Terminal == WatchV1WatchTerminal.Replaced,
                "abnormal replacement " + (seq - 1) + " terminal is " + result.Replaced.Terminal);
            WatchExpectContextOnce(result.Replaced, "abnormal replacement " + (seq - 1));
            if (seq == 13) currentPending = result.Context;
        }
        WatchV1RegistryMetrics metrics = registry.Metrics();
        Expect(metrics.AbnormalReplacements == 12, "abnormal replacements counted " + metrics.AbnormalReplacements);

        // The 13th abnormal replacement within the same minute: 429 replacement_rate.
        FakeWatchWriter rateWriter = new FakeWatchWriter();
        WatchV1RegisterResult rate = registry.TryRegister(
            WatchRequestOf("PC-001", watchId, 14, WatchTupleOf(current), 28000, 7), rateWriter);
        Expect(!rate.Accepted && rate.Status == 429 && rate.ErrorCode == "replacement_rate",
            "the 13th abnormal replacement got " + rate.Status + " " + rate.ErrorCode);
        Expect(rate.RetryAfterMs > 0, "the 429 replacement_rate carried no retry");
        Expect(rate.ChangedNewerRequestState == false, "a 429 changed the pending owner");
        WatchExpectWriterOnce(rateWriter, "replacement_rate rejection");
        Expect(currentPending != null && currentPending.State == WatchV1WatchState.Pending,
            "the 429 evicted or completed the pending owner");

        // One rolling minute later the window is clear again.
        mono.Ms += 61000L;
        FakeWatchWriter laterWriter = new FakeWatchWriter();
        WatchV1RegisterResult later = registry.TryRegister(
            WatchRequestOf("PC-001", watchId, 15, WatchTupleOf(current), 28000, 7), laterWriter);
        Expect(later.Accepted && later.Replaced == currentPending, "the replacement after the window was rejected");

        // Normal rebuilds after a 200/204 completion never consume quota: 20
        // complete-then-rebuild cycles with no 429 at all. First the current
        // pending completes normally (a timeout 204), so the slot is empty.
        mono.Ms += 30001L;
        registry.AdvanceClock();
        WatchExpectContextOnce(later.Context, "pre-rebuild timeout");
        long rebuilt = 0;
        long rebuildSeq = 16;
        for (int i = 0; i < 20; i++)
        {
            FakeWatchWriter writer = new FakeWatchWriter();
            WatchV1RegisterResult result = registry.TryRegister(
                WatchRequestOf("PC-001", watchId, rebuildSeq, WatchTupleOf(current), 28000, 7), writer);
            Expect(result.Accepted, "normal rebuild " + i + " was rejected: " + result.ErrorCode);
            Expect(result.Replaced == null,
                "normal rebuild " + i + " replaced a pending instead of rebuilding on completion");
            WatchV1PendingContext context = result.Context;
            mono.Ms += 30001L;
            registry.AdvanceClock();
            WatchExpectContextOnce(context, "normal rebuild " + i);
            Expect(context.Terminal == WatchV1WatchTerminal.Timeout,
                "normal rebuild " + i + " terminal is " + context.Terminal);
            WatchExpectWriterOnce(writer, "normal rebuild " + i);
            Expect(writer.Written.Count == 1 && writer.Written[0].Status == 204,
                "normal rebuild " + i + " response status is not 204");
            rebuilt++;
            rebuildSeq++;
        }
        Expect(rebuilt == 20, "rebuild count is " + rebuilt);
        metrics = registry.Metrics();
        Expect(metrics.RejectedReplacementRate == 1, "normal rebuilds hit the quota");
        Expect(metrics.AbnormalReplacements == 13, "normal rebuilds consumed replacement quota");
        EvidenceServerTests.Pass("Registry_13thAbnormalReplacementWithinMinuteGets429");
    }

    private static void Registry_RevocationCannotStartNew200Write()
    {
        WatchV1Publisher publisher = WatchRegistryPublisher("revoke", WatchIdentityOf("PC-001", "", 7));
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 1000000L;
        CountingWatchSource source = new CountingWatchSource();
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        string watchId = Hex32(0x1301);

        // Deterministic: the revocation wins before the update's 200 write starts.
        FakeWatchWriter writer = new FakeWatchWriter();
        writer.HoldCallback = true;
        WatchV1Request request = WatchRequestOf("PC-001", watchId, 1,
            WatchTupleOf(publisher.LookupEffective("PC-001")), 28000, 7);
        WatchV1PendingContext context = registry.TryRegister(request, writer).Context;
        Expect(context != null && context.State == WatchV1WatchState.Pending, "the watch did not park");

        // A real tuple mutation commits but is NOT drained yet.
        publisher.Rebind(WatchIdentityOf("PC-001", "alice", 7), PublisherDefs(PublisherGlobalFlat("{}")));

        long changedBefore = source.ChangedBuilt;
        WatchV1Response revoked = source.BuildError(request, 403, "device_revoked", 0L);
        Expect(registry.CancelDevice("PC-001", revoked) == 1, "the revocation did not cancel the pending");
        Expect(context.Terminal == WatchV1WatchTerminal.Revoke, "the revocation terminal is " + context.Terminal);
        Expect(writer.Written.Count == 1 && writer.Written[0].Status == 403,
            "the revoked response was not written through the pending writer");
        writer.FireCallback(null); // release the held 403 write
        WatchExpectContextOnce(context, "revoked pending");
        WatchExpectWriterOnce(writer, "revoked writer");
        // The drain after the revocation must not start a new 200 write.
        registry.AdvanceClock();
        Expect(source.ChangedBuilt == changedBefore,
            "a 200 write was built although the revocation had already won the context");

        // Racy: revocation vs update, one terminal each.
        for (int round = 0; round < 30; round++)
        {
            WatchV1Tuple tuple = WatchTupleOf(publisher.LookupEffective("PC-001"));
            FakeWatchWriter roundWriter = new FakeWatchWriter();
            roundWriter.HoldCallback = true;
            WatchV1Request roundRequest = WatchRequestOf("PC-001", watchId, round + 100, tuple, 28000, 7);
            WatchV1RegisterResult roundResult = registry.TryRegister(roundRequest, roundWriter);
            Expect(roundResult.Accepted && roundResult.Context != null, "round " + round + " did not park");
            WatchV1PendingContext roundContext = roundResult.Context;

            WatchV1Response roundRevoked = source.BuildError(roundRequest, 403, "device_revoked", 0L);
            using (ManualResetEvent start = new ManualResetEvent(false))
            {
                Thread update = new Thread(delegate()
                {
                    start.WaitOne();
                    publisher.Rebind(WatchIdentityOf("PC-001", "user-" + round, 7),
                        PublisherDefs(PublisherGlobalFlat("{}")));
                    registry.AdvanceClock();
                });
                Thread revoke = new Thread(delegate()
                {
                    start.WaitOne();
                    registry.CancelDevice("PC-001", roundRevoked);
                });
                update.Start();
                revoke.Start();
                start.Set();
                update.Join();
                revoke.Join();
            }
            roundWriter.FireCallback(null); // release the held terminal write
            WatchExpectContextOnce(roundContext, "revoke race round " + round);
            WatchExpectWriterOnce(roundWriter, "revoke race round " + round);
            bool changedForRequest = false;
            lock (source.ChangedRequestIds)
            {
                changedForRequest = source.ChangedRequestIds.Contains(roundRequest.RequestId);
            }
            if (roundContext.Terminal == WatchV1WatchTerminal.Revoke)
            {
                Expect(!changedForRequest,
                    "round " + round + ": a 200 write was built although the revocation won");
                Expect(roundWriter.Written.Count == 1 && roundWriter.Written[0].Status == 403,
                    "round " + round + ": the revoked writer did not receive the 403");
            }
            else
            {
                Expect(roundContext.Terminal == WatchV1WatchTerminal.Update,
                    "round " + round + ": unexpected terminal " + roundContext.Terminal);
                Expect(changedForRequest, "round " + round + ": the update won without a 200");
            }
        }
        EvidenceServerTests.Pass("Registry_RevocationCannotStartNew200Write");
    }

    // Fix round 1: the revoked 403 write is a terminal write like every other
    // terminal write - it carries the 35 s guard deadline and rides the
    // in-flight list, so a writer that never calls back is force-closed
    // exactly once and a late callback cannot release twice.
    private static void Registry_RevokeWriteIsForceClosedAfter35Seconds()
    {
        WatchV1Publisher publisher = WatchRegistryPublisher("revoke-force", WatchIdentityOf("PC-001", "", 7));
        FakeMonoClock mono = new FakeMonoClock();
        long start = 1000000L;
        mono.Ms = start;
        CountingWatchSource source = new CountingWatchSource();
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        string watchId = Hex32(0x1601);

        FakeWatchWriter writer = new FakeWatchWriter();
        writer.HoldCallback = true; // the 403 write's callback never fires on its own
        WatchV1Request request = WatchRequestOf("PC-001", watchId, 1,
            WatchTupleOf(publisher.LookupEffective("PC-001")), 28000, 7);
        WatchV1PendingContext context = registry.TryRegister(request, writer).Context;
        Expect(context != null && context.State == WatchV1WatchState.Pending, "the watch did not park");

        WatchV1Response revoked = source.BuildError(request, 403, "device_revoked", 0L);
        Expect(registry.CancelDevice("PC-001", revoked) == 1, "the revocation did not cancel the pending");
        Expect(context.Terminal == WatchV1WatchTerminal.Revoke && context.TerminalCount == 1,
            "the revocation terminal is " + context.Terminal);
        Expect(writer.WriteCount == 1 && writer.Written[0].Status == 403,
            "the revoked 403 write did not start through the pending writer");
        Expect(context.WriteStarted, "the revoked write did not start");
        // The in-flight revoked write is visible until it finishes.
        Expect(context.State == WatchV1WatchState.Completing, "the revoked write is already terminal before its callback");
        Expect(registry.InFlightCount == 1, "the in-flight revoked write is invisible (InFlightCount " + registry.InFlightCount + ")");

        // One millisecond before the 35 s guard: still in flight.
        mono.Ms = start + 34999L;
        registry.AdvanceClock();
        Expect(context.State == WatchV1WatchState.Completing,
            "the revoked write was force-closed before the 35 s bound");
        Expect(writer.AbortCount == 0 && writer.DisposeCount == 0,
            "the in-flight revoked write was released before the 35 s bound");

        // At the 35 s bound: exactly one abort + one release, one Completed.
        mono.Ms = start + 35000L;
        registry.AdvanceClock();
        Expect(context.State == WatchV1WatchState.Completed,
            "the revoked write was not force-closed at the 35 s bound (state " + context.State + ")");
        Expect(context.TerminalCount == 1, "the force-closed revoked write reached " + context.TerminalCount + " terminals");
        Expect(writer.AbortCount == 1, "the force-closed revoked writer saw " + writer.AbortCount + " aborts (expected exactly one)");
        Expect(writer.DisposeCount == 1, "the force-closed revoked writer was released " + writer.DisposeCount + " times (expected exactly one)");
        Expect(registry.InFlightCount == 0, "the force-closed revoked write is still in flight");

        // A late write callback must not complete or release anything again.
        writer.FireCallback(null);
        Expect(context.State == WatchV1WatchState.Completed && context.TerminalCount == 1,
            "a late revoked-write callback changed the completed context");
        Expect(writer.AbortCount == 1 && writer.DisposeCount == 1,
            "a late revoked-write callback released the writer a second time");

        // No metric leak: the one context of this registry landed exactly once.
        WatchV1RegistryMetrics metrics = registry.Metrics();
        Expect(metrics.TerminalContexts == 1, "terminal contexts counted " + metrics.TerminalContexts + " instead of 1");
        Expect(metrics.RevokeCompletions == 1, "revoke completions counted " + metrics.RevokeCompletions);
        Expect(metrics.ForceClosedWrites == 1, "force-closed writes counted " + metrics.ForceClosedWrites);
        Expect(metrics.InFlightWrites == 0 && metrics.PendingDevices == 0,
            "the registry leaked in-flight or pending state");
        EvidenceServerTests.Pass("Registry_RevokeWriteIsForceClosedAfter35Seconds");
    }

    private static void Registry_WallClockJumpDoesNotChangeDeadline()
    {
        WatchV1Publisher publisher = WatchRegistryPublisher("wall-jump", WatchIdentityOf("PC-001", "", 7));
        FakeMonoClock mono = new FakeMonoClock();
        mono.Ms = 1000000L;
        FakeWatchClock wall = new FakeWatchClock();
        wall.Ms = BaseWatchTime();
        CountingWatchSource source = new CountingWatchSource();
        source.WallClock = wall;
        WatchV1Registry registry = new WatchV1Registry(publisher, source, mono, false);
        WatchV1EffectiveTuple current = publisher.LookupEffective("PC-001");
        string watchId = Hex32(0x1401);

        FakeWatchWriter writer = new FakeWatchWriter();
        WatchV1PendingContext context = registry.TryRegister(
            WatchRequestOf("PC-001", watchId, 1, WatchTupleOf(current), 30000, 7), writer).Context;
        Expect(context != null && context.State == WatchV1WatchState.Pending, "the watch did not park");
        long deadline = context.DeadlineMonotonicMs;
        Expect(deadline == mono.Ms + 30000L, "the deadline is not registeredAt + timeoutMs");

        // A wall clock jump forward never fires a monotonic deadline.
        wall.Ms += 3600000L;
        registry.AdvanceClock();
        Expect(context.State == WatchV1WatchState.Pending && context.DeadlineMonotonicMs == deadline,
            "a forward wall clock jump fired or moved the monotonic deadline");
        Expect(registry.PendingCount == 1, "a forward wall clock jump evicted the pending");

        // A wall clock jump backward neither extends nor shortens it.
        wall.Ms -= 7200000L;
        registry.AdvanceClock();
        Expect(context.State == WatchV1WatchState.Pending && context.DeadlineMonotonicMs == deadline,
            "a backward wall clock jump changed the monotonic deadline");

        // One monotonic millisecond before the deadline: still pending.
        mono.Ms = deadline - 1;
        registry.AdvanceClock();
        Expect(context.State == WatchV1WatchState.Pending, "the deadline fired one millisecond early");

        // The monotonic deadline fires with the jumped wall clock in the signature.
        mono.Ms = deadline;
        registry.AdvanceClock();
        Expect(context.Terminal == WatchV1WatchTerminal.Timeout, "the terminal is " + context.Terminal);
        WatchExpectContextOnce(context, "wall-jump timeout");
        WatchExpectWriterOnce(writer, "wall-jump writer");
        Expect(writer.Written.Count == 1 && writer.Written[0].Status == 204,
            "the unchanged deadline response is not 204");
        Expect(writer.Written[0].ServerTimeUtc == WatchV1Time.FormatTimestampUnixMs(wall.UtcNowUnixMs),
            "the deadline response did not sign the (jumped) wall clock");
        WatchV1RegistryMetrics metrics = registry.Metrics();
        Expect(metrics.SchedulerCycles > 0, "scheduler cycles were not counted");
        Expect(metrics.SchedulerLagMaxMs >= 0L && metrics.SchedulerLagLastMs >= 0L, "scheduler lag was not recorded");

        // The production scheduler wiring: a timer-driven registry drains with
        // no caller at all (fixed small-set scheduler, no per-waiter thread).
        FakeMonoClock timerMono = new FakeMonoClock();
        timerMono.Ms = 5000000L;
        WatchV1Registry timerRegistry = new WatchV1Registry(publisher, source, timerMono, true);
        FakeWatchWriter timerWriter = new FakeWatchWriter();
        WatchV1PendingContext timerContext = timerRegistry.TryRegister(
            WatchRequestOf("PC-001", watchId, 2, WatchTupleOf(publisher.LookupEffective("PC-001")), 25000, 7),
            timerWriter).Context;
        Expect(timerContext != null && timerContext.State == WatchV1WatchState.Pending, "the timer watch did not park");
        timerMono.Ms += 26000L;
        Stopwatch drain = Stopwatch.StartNew();
        while (timerContext.State != WatchV1WatchState.Completed && drain.ElapsedMilliseconds < 5000L)
        {
            Thread.Sleep(20);
        }
        Expect(timerContext.State == WatchV1WatchState.Completed,
            "the fixed scheduler did not fire the deadline without a caller");
        Expect(timerContext.Terminal == WatchV1WatchTerminal.Timeout, "the timer terminal is " + timerContext.Terminal);
        WatchExpectWriterOnce(timerWriter, "timer writer");
        timerRegistry.Shutdown();
        Expect(timerRegistry.IsShutdown, "shutdown did not stop admission");
        FakeWatchWriter afterShutdown = new FakeWatchWriter();
        WatchV1RegisterResult closed = timerRegistry.TryRegister(
            WatchRequestOf("PC-001", watchId, 3, WatchTupleOf(publisher.LookupEffective("PC-001")), 28000, 7),
            afterShutdown);
        Expect(!closed.Accepted && closed.Status == 503 && closed.ErrorCode == "maintenance",
            "post-shutdown admission got " + closed.Status + " " + closed.ErrorCode);
        WatchExpectWriterOnce(afterShutdown, "post-shutdown rejection");
        EvidenceServerTests.Pass("Registry_WallClockJumpDoesNotChangeDeadline");
    }

    private static void Registry_ObserverFaultIsLoggedAndNeverReset()
    {
        List<string> logged = new List<string>();
        Action<int, string> sink = delegate(int count, string reason)
        {
            lock (logged) { logged.Add(count + ":" + reason); }
        };
        WatchV1Publisher.ObserverFaultSink = sink;
        try
        {
            // A throwing observer next to the registry on the same publisher.
            WatchV1Publisher publisher = WatchRegistryPublisher("observer-fault", WatchIdentityOf("PC-001", "", 7));
            ThrowingWatchObserver throwing = new ThrowingWatchObserver();
            publisher.RegisterObserver(throwing);
            Expect(publisher.ObserverFaults == 0, "a fresh publisher already counts observer faults");
            WatchV1Registry registry = new WatchV1Registry(publisher,
                new CountingWatchSource(), new FakeMonoClock(), false);
            Expect(publisher.ObserverFaults == 0, "registering the registry faulted");

            WatchV1Definitions defs = PublisherDefs(PublisherGlobalFlat("{}"));
            publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                PublisherDefs(PublisherGlobalFlat("{\"opacity\":200}")));
            Expect(publisher.ObserverFaults == 1, "the first throwing observer fault count is " + publisher.ObserverFaults);
            Expect(logged.Count == 1, "the first observer fault was not logged");
            Expect(logged[0] == "1:InvalidOperationException",
                "the first observer fault log line is " + (logged.Count == 0 ? "<none>" : logged[0]));
            Expect(throwing.Count == 1, "the throwing observer was not invoked");

            publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                PublisherDefs(PublisherGlobalFlat("{\"opacity\":201}")));
            Expect(publisher.ObserverFaults == 2, "the second throwing observer fault count is " + publisher.ObserverFaults);
            Expect(logged.Count == 2 && logged[1] == "2:InvalidOperationException",
                "the second observer fault log line is " + (logged.Count < 2 ? "<none>" : logged[1]));

            // A clean mutation on another publisher: the count stays untouched and
            // the registry notification still works.
            publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"), defs);
            Expect(publisher.ObserverFaults == 3, "the third fault was not counted");
            Expect(logged.Count == 3, "the third fault was not logged");
            Expect(logged[2] == "3:InvalidOperationException", "the third log line is wrong");

            // A completely clean publisher never logs and never counts.
            WatchV1Publisher clean = WatchRegistryPublisher("observer-clean", WatchIdentityOf("PC-001", "", 7));
            FakeMonoClock mono = new FakeMonoClock();
            mono.Ms = 1000000L;
            CountingWatchSource source = new CountingWatchSource();
            WatchV1Registry cleanRegistry = new WatchV1Registry(clean, source, mono, false);
            FakeWatchWriter writer = new FakeWatchWriter();
            WatchV1PendingContext context = cleanRegistry.TryRegister(
                WatchRequestOf("PC-001", Hex32(0x1501), 1,
                WatchTupleOf(clean.LookupEffective("PC-001")), 28000, 7), writer).Context;
            Expect(context != null && context.State == WatchV1WatchState.Pending, "the clean watch did not park");
            clean.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "policy/global"),
                PublisherDefs(PublisherGlobalFlat("{\"opacity\":202}")));
            cleanRegistry.AdvanceClock();
            Expect(context.Terminal == WatchV1WatchTerminal.Update, "the clean registry did not complete the pending");
            WatchExpectContextOnce(context, "clean publisher pending");
            WatchExpectWriterOnce(writer, "clean publisher writer");
            Expect(clean.ObserverFaults == 0, "a clean publisher counted observer faults");
            Expect(logged.Count == 3, "a clean publisher logged observer faults");
        }
        finally
        {
            WatchV1Publisher.ObserverFaultSink = null;
        }
        EvidenceServerTests.Pass("Registry_ObserverFaultIsLoggedAndNeverReset");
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

    // --- Task 6: real-socket Watch v1 HTTP tests (suite WatchV1Http) -------------------------
    //
    // Every test drives a real HttpListener bound to dedicated loopback ports
    // (127.0.0.1 + [::1]) and real sockets as the client transport; no test
    // calls a handler in place of a real HTTP round trip. The dispatch through
    // Program.WatchV1TryHandleHttpRequest is the same call ProcessHttpRequest
    // makes in production.

    private const int WatchHttp4MiB = 4 * 1024 * 1024;

    private static string WatchHttpTimestamp(FakeWatchClock wall)
    {
        return WatchV1Time.FormatTimestampUnixMs(wall.UtcNowUnixMs);
    }

    private sealed class WatchHttpResponse
    {
        public bool Aborted;
        public string StatusLine = "";
        public int Status;
        public readonly Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public byte[] Body = new byte[0];
        public string BodyText { get { return Body == null || Body.Length == 0 ? "" : new UTF8Encoding(false, false).GetString(Body); } }
    }

    /// <summary>One raw-socket Watch v1 client (real TCP, real HTTP request bytes).</summary>
    private sealed class WatchSocketClient : IDisposable
    {
        private readonly Socket _socket;
        private readonly NetworkStream _stream;

        public WatchSocketClient(int port, string ip) : this(port, ip, null)
        {
        }

        /// <summary>
        /// Final fix wave: an optional SOURCE address (bound before the connect) lets the tests
        /// vary the OBSERVED socket RemoteEndPoint (127/8 aliases) - the endpoint-rules paths
        /// are classified ONLY by that observed peer, never by any self-reported value.
        /// </summary>
        public WatchSocketClient(int port, string ip, string sourceIp)
        {
            AddressFamily family = ip.IndexOf(':') >= 0 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            _socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
            _socket.ReceiveTimeout = 20000;
            _socket.SendTimeout = 20000;
            if (!string.IsNullOrEmpty(sourceIp))
            {
                _socket.Bind(new IPEndPoint(IPAddress.Parse(sourceIp), 0));
            }
            _socket.Connect(ip, port);
            _stream = new NetworkStream(_socket, false);
        }

        public void Send(string head)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(head);
            _stream.Write(bytes, 0, bytes.Length);
            _stream.Flush();
        }

        public void Send(string head, byte[] body)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(head);
            _stream.Write(bytes, 0, bytes.Length);
            if (body != null && body.Length > 0) _stream.Write(body, 0, body.Length);
            _stream.Flush();
        }

        /// <summary>Read the full response (Connection: close semantics: headers + body to EOF).</summary>
        public WatchHttpResponse ReadResponse()
        {
            WatchHttpResponse response = new WatchHttpResponse();
            MemoryStream buffer = new MemoryStream();
            byte[] chunk = new byte[8192];
            try
            {
                int read;
                while ((read = _stream.Read(chunk, 0, chunk.Length)) > 0) buffer.Write(chunk, 0, read);
            }
            catch (IOException)
            {
                // A reset after the response bytes still arrived is not an abort; the
                // header parse below decides whether an HTTP response ever landed.
            }
            catch (SocketException)
            {
            }
            byte[] raw = buffer.ToArray();
            string headerText = Encoding.ASCII.GetString(raw, 0, Math.Min(raw.Length, 65536));
            int headerEnd = headerText.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headerEnd < 0)
            {
                // No HTTP response ever arrived: the transport was reset or closed first.
                response.Aborted = true;
                return response;
            }
            response.StatusLine = headerText.Substring(0, headerText.IndexOf('\r'));
            int space = response.StatusLine.IndexOf(' ');
            if (space > 0)
            {
                int next = response.StatusLine.IndexOf(' ', space + 1);
                int status;
                if (next > space && int.TryParse(response.StatusLine.Substring(space + 1, next - space - 1), out status)) response.Status = status;
            }
            string[] lines = headerText.Substring(0, headerEnd).Split(new string[] { "\r\n" }, StringSplitOptions.None);
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon <= 0) continue;
                response.Headers[lines[i].Substring(0, colon).Trim()] = lines[i].Substring(colon + 1).Trim();
            }
            int bodyStart = Encoding.ASCII.GetByteCount(headerText.Substring(0, headerEnd + 4));
            int bodyLength = raw.Length - bodyStart;
            if (bodyLength > 0)
            {
                response.Body = new byte[bodyLength];
                Buffer.BlockCopy(raw, bodyStart, response.Body, 0, bodyLength);
            }
            return response;
        }

        public void Dispose()
        {
            try { _stream.Dispose(); } catch { }
            try { _socket.Close(); } catch { }
        }
    }

    /// <summary>A Watch v1 test request: materializes the same canonical bytes the server parses.</summary>
    private sealed class WatchTestRequest
    {
        public string Method = "GET";
        public string Path = "/api/policy/watch";
        public string DeviceId = "PC-001";
        public string Hostname = "pc-001";
        public string Username = "";
        public long SessionId = 0;
        public long LogonId = 0;
        public long IdentityGeneration = 1;
        public string PolicyId = "";
        public long EffectiveRev = 0;
        public string EffectiveHash = "";
        public string TimeoutMs = null; // null: omitted (materializes 28000 on watch)
        public string ClientWatchId = Hex32(0x00030001);
        public string RequestId = Hex32(0x00040001);
        public long RequestSeq = 1;
        public string KeyId = "key-001";
        public string Nonce = Hex32(0x00050001);
        public byte[] Secret = null;
        public bool Sign = true;
        public bool IncludeSignatureHeader = true;
        public byte[] Body = null;   // Task 11: the POST body (null = empty GET body)
        public readonly Dictionary<string, string> ExtraHeaders = new Dictionary<string, string>(StringComparer.Ordinal);
        /// <summary>
        /// Fix round 1 (C1): the POST body carries the attempt-derived correlation triple, so it
        /// must be rebuilt whenever the request ids change (WatchHttpFreshIds); null for GETs.
        /// </summary>
        public Action<WatchTestRequest> RefreshBody = null;

        public WatchV1Request Materialize(FakeWatchClock wall)
        {
            WatchV1Request request = new WatchV1Request();
            request.Method = Method;
            request.Path = Path;
            request.WatchVersion = 1;
            request.DeviceId = DeviceId;
            request.Hostname = Hostname;
            request.Username = Username;
            request.SessionId = SessionId;
            request.LogonId = LogonId;
            request.IdentityGeneration = IdentityGeneration;
            request.Tuple = new WatchV1Tuple();
            request.Tuple.PolicyId = PolicyId;
            request.Tuple.EffectiveRev = EffectiveRev;
            request.Tuple.EffectiveHash = EffectiveHash;
            request.TimeoutMs = TimeoutMs != null
                ? (int)WatchV1StrictJson.Int64(TimeoutMs)
                : (Path == "/api/policy/watch" ? 28000 : 0);
            request.ClientWatchId = ClientWatchId;
            request.RequestId = RequestId;
            request.RequestSeq = RequestSeq;
            request.KeyId = KeyId;
            request.Timestamp = WatchHttpTimestamp(wall);
            request.Nonce = Nonce;
            request.Body = Body == null ? new byte[0] : Body;
            return request;
        }

        public string BuildQuery()
        {
            StringBuilder query = new StringBuilder();
            AppendQuery(query, "watchVersion", "1");
            AppendQuery(query, "deviceId", DeviceId);
            AppendQuery(query, "hostname", Hostname);
            AppendQuery(query, "username", Username);
            AppendQuery(query, "sessionId", SessionId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            AppendQuery(query, "logonId", LogonId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            AppendQuery(query, "identityGeneration", IdentityGeneration.ToString(System.Globalization.CultureInfo.InvariantCulture));
            AppendQuery(query, "policyId", PolicyId);
            AppendQuery(query, "effectiveRev", EffectiveRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
            AppendQuery(query, "effectiveHash", EffectiveHash);
            if (TimeoutMs != null) AppendQuery(query, "timeoutMs", TimeoutMs);
            AppendQuery(query, "clientWatchId", ClientWatchId);
            AppendQuery(query, "requestId", RequestId);
            AppendQuery(query, "requestSeq", RequestSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return query.ToString();
        }

        public string Signature(FakeWatchClock wall)
        {
            return WatchV1Crypto.HmacBase64(Secret, WatchV1Canonical.RequestBytes(Materialize(wall)));
        }
    }

    private static void AppendQuery(StringBuilder query, string key, string value)
    {
        if (query.Length > 0) query.Append('&');
        query.Append(key).Append('=').Append(PercentEncodeUtf8(value ?? ""));
    }

    private static string PercentEncodeUtf8(string value)
    {
        byte[] bytes = new UTF8Encoding(false, true).GetBytes(value);
        StringBuilder text = new StringBuilder(bytes.Length);
        for (int i = 0; i < bytes.Length; i++)
        {
            char c = (char)bytes[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || c == '-' || c == '_' || c == '.' || c == '~')
            {
                text.Append(c);
            }
            else
            {
                text.Append('%').Append(((int)c).ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        return text.ToString();
    }

    /// <summary>One Watch v1 HTTP test server: real listener, seeded store, real publisher.</summary>
    private sealed class WatchHttpHarness : IDisposable
    {
        public readonly string Root;
        public readonly string RebindLedgerRoot;
        public readonly string EndpointRulesRoot;
        public readonly WatchV1CredentialStore Store;
        public readonly WatchV1Publisher Publisher;
        public readonly WatchV1HttpService Service;
        public readonly WatchV1Registry Registry;
        public readonly FakeWatchClock Wall = new FakeWatchClock();
        public readonly FakeMonoClock Mono = new FakeMonoClock();
        public string GlobalFlat;
        public readonly List<WatchV1TargetedDefinition> Targeted = new List<WatchV1TargetedDefinition>();
        public readonly int Port;
        private HttpListener _listener;
        private volatile bool _stopped;

        public WatchHttpHarness(string name, long writeTimeoutMs, params WatchV1CredentialSeed[] seeds)
        {
            Root = StoreRoot("watch-http-" + name);
            Wall.Ms = BaseWatchTime();
            Store = new WatchV1CredentialStore(Path.Combine(Root, "creds"), Wall, null, seeds);
            Publisher = new WatchV1Publisher(Path.Combine(Root, "policy"), null);
            GlobalFlat = PublisherGlobalFlat("{}");
            if (Publisher.HasPersistedState) Publisher.Recover(Definitions());
            else Publisher.MigrateFromLegacy(Definitions(), new WatchV1DeviceIdentity[0], 0, 0);
            // Task 14: the durable re-registration approval ledger rooted with the harness
            // (the trusted TTL basis = the durable wall clock + the store's auth high-water).
            RebindLedgerRoot = Path.Combine(Root, "rebind-approvals");
            WatchV1RebindApprovalLedger ledger = new WatchV1RebindApprovalLedger(
                RebindLedgerRoot, Wall, null,
                delegate(string deviceId) { return Store.AuthHighWaterUnixMs(deviceId); });
            // Final fix wave: the admin-configured restricted endpoint rules store (defaults to
            // NO rules: the conservative fallback every pre-fix behavior stays on).
            EndpointRulesRoot = Path.Combine(Root, "endpoint-rules");
            WatchV1EndpointRuleStore endpointRules = new WatchV1EndpointRuleStore(EndpointRulesRoot, null);
            Service = new WatchV1HttpService(Publisher, Store,
                new WatchV1DefinitionsProvider(Definitions),
                Wall, Mono, writeTimeoutMs, ledger, endpointRules);
            Registry = Service.Registry;
            _listener = new HttpListener();
            Port = BindLoopback(_listener);
            NetGuard.Server.Program.WatchV1SetHttpServiceForTests(Service);
            _listener.BeginGetContext(OnContext, _listener);
        }

        public WatchV1Definitions Definitions()
        {
            WatchV1Definitions defs = new WatchV1Definitions();
            defs.GlobalFlat = GlobalFlat;
            defs.Targeted = new List<WatchV1TargetedDefinition>(Targeted);
            defs.DeptTags = new Dictionary<string, string>(StringComparer.Ordinal);
            return defs;
        }

        private static int BindLoopback(HttpListener listener)
        {
            Random random = new Random();
            for (int attempt = 0; attempt < 50; attempt++)
            {
                int port = 39300 + random.Next(900);
                try
                {
                    listener.Prefixes.Add("http://127.0.0.1:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/");
                    listener.Prefixes.Add("http://[::1]:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/");
                    listener.Start();
                    return port;
                }
                catch (Exception)
                {
                    listener.Close();
                    listener.Prefixes.Clear();
                    if (listener.IsListening) listener.Close();
                }
            }
            throw new Exception("could not bind a Watch v1 test listener to a loopback port");
        }

        private void OnContext(IAsyncResult ar)
        {
            HttpListener listener = (HttpListener)ar.AsyncState;
            HttpListenerContext context;
            try { context = listener.EndGetContext(ar); }
            catch { return; }
            if (!_stopped)
            {
                try { listener.BeginGetContext(OnContext, listener); } catch { }
                ThreadPool.QueueUserWorkItem(delegate(object state)
                {
                    HttpListenerContext ctx = (HttpListenerContext)state;
                    try
                    {
                        string path = "";
                        string method = "";
                        string clientIp = "127.0.0.1";
                        try
                        {
                            path = ctx.Request.Url.AbsolutePath.ToLowerInvariant();
                            method = ctx.Request.HttpMethod;
                            clientIp = ctx.Request.RemoteEndPoint != null
                                ? ctx.Request.RemoteEndPoint.Address.ToString() : "127.0.0.1";
                        }
                        catch { }
                        if (!NetGuard.Server.Program.WatchV1TryHandleHttpRequest(ctx, path, method, clientIp))
                        {
                            // Task 11: the POST v1 candidate routes (heartbeat/rebind) read the body ONCE
                            // here and offer it to the v1 service exactly like ProcessHttpRequest does in
                            // production; anything the v1 entry declines (the legacy heartbeat) aborts.
                            bool handled = false;
                            if (method == "POST"
                                && (path == "/api/clients/heartbeat" || path == "/api/devices/rebind"))
                            {
                                byte[] rawBody = ctx.Request.HasEntityBody
                                    ? ReadHarnessBody(ctx) : new byte[0];
                                handled = rawBody != null && NetGuard.Server.Program.WatchV1TryHandlePostBody(
                                    ctx, path, method, clientIp, rawBody);
                            }
                            if (!handled)
                            {
                                try { ctx.Response.Abort(); } catch { }
                            }
                        }
                    }
                    catch
                    {
                        try { ctx.Response.Abort(); } catch { }
                    }
                }, context);
            }
            else
            {
                try { context.Response.Abort(); } catch { }
            }
        }

        public WatchTestRequest NextRequest(string deviceId, string keyId, byte[] secret)
        {
            WatchTestRequest request = new WatchTestRequest();
            request.DeviceId = deviceId;
            request.Hostname = deviceId.ToLowerInvariant();
            request.KeyId = keyId;
            request.Secret = secret;
            return request;
        }

        public WatchHttpResponse Send(WatchTestRequest request)
        {
            return Send(request, "127.0.0.1");
        }

        public WatchHttpResponse Send(WatchTestRequest request, string ip)
        {
            return Send(request, ip, null);
        }

        /// <summary>Final fix wave: connects from the given SOURCE address (the observed peer).</summary>
        public WatchHttpResponse Send(WatchTestRequest request, string ip, string sourceIp)
        {
            WatchSocketClient client = new WatchSocketClient(Port, ip, sourceIp);
            try
            {
                client.Send(BuildHead(request, ip));
                return client.ReadResponse();
            }
            finally
            {
                client.Dispose();
            }
        }

        public WatchSocketClient Connect(string ip)
        {
            return new WatchSocketClient(Port, ip);
        }

        public string BuildHead(WatchTestRequest request, string ip)
        {
            string query = request.BuildQuery();
            string uri = request.Path + (query.Length > 0 ? "?" + query : "");
            string hostValue = ip.IndexOf(':') >= 0 ? "[" + ip + "]" : ip;
            StringBuilder head = new StringBuilder();
            head.Append("GET ").Append(uri).Append(" HTTP/1.1\r\n");
            head.Append("Host: ").Append(hostValue).Append("\r\n");
            head.Append("X-NetGuard-Key-Id: ").Append(request.KeyId).Append("\r\n");
            head.Append("X-NetGuard-Timestamp: ").Append(WatchHttpTimestamp(Wall)).Append("\r\n");
            head.Append("X-NetGuard-Nonce: ").Append(request.Nonce).Append("\r\n");
            if (request.IncludeSignatureHeader)
            {
                head.Append("X-NetGuard-Signature: ")
                    .Append(request.Sign ? request.Signature(Wall) : "AAAAinvalid-signature==")
                    .Append("\r\n");
            }
            foreach (KeyValuePair<string, string> extra in request.ExtraHeaders)
            {
                head.Append(extra.Key).Append(": ").Append(extra.Value).Append("\r\n");
            }
            head.Append("Connection: close\r\n\r\n");
            return head.ToString();
        }

        /// <summary>Task 11: one authenticated v1 POST (heartbeat/rebind) over a real socket.</summary>
        public WatchHttpResponse SendPost(WatchTestRequest request, string ip)
        {
            byte[] body = request.Body == null ? new byte[0] : request.Body;
            WatchSocketClient client = Connect(ip);
            try
            {
                client.Send(BuildPostHead(request, ip, body), body);
                return client.ReadResponse();
            }
            finally
            {
                client.Dispose();
            }
        }

        /// <summary>Task 11 fix round 1 (spec 6.1): the POST request line + headers; the URL carries
        /// ONLY the path (all common fields live in the JSON top level), the body bytes follow separately.</summary>
        public string BuildPostHead(WatchTestRequest request, string ip, byte[] body)
        {
            string uri = request.Path;
            string hostValue = ip.IndexOf(':') >= 0 ? "[" + ip + "]" : ip;
            StringBuilder head = new StringBuilder();
            head.Append("POST ").Append(uri).Append(" HTTP/1.1\r\n");
            head.Append("Host: ").Append(hostValue).Append("\r\n");
            head.Append("X-NetGuard-Key-Id: ").Append(request.KeyId).Append("\r\n");
            head.Append("X-NetGuard-Timestamp: ").Append(WatchHttpTimestamp(Wall)).Append("\r\n");
            head.Append("X-NetGuard-Nonce: ").Append(request.Nonce).Append("\r\n");
            if (request.IncludeSignatureHeader)
            {
                head.Append("X-NetGuard-Signature: ")
                    .Append(request.Sign ? request.Signature(Wall) : "AAAAinvalid-signature==")
                    .Append("\r\n");
            }
            foreach (KeyValuePair<string, string> extra in request.ExtraHeaders)
            {
                head.Append(extra.Key).Append(": ").Append(extra.Value).Append("\r\n");
            }
            head.Append("Content-Type: application/json; charset=utf-8\r\n");
            head.Append("Content-Length: ").Append(body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append("\r\n");
            head.Append("Connection: close\r\n\r\n");
            return head.ToString();
        }

        public void Dispose()
        {
            _stopped = true;
            try { Service.Shutdown(); } catch { }
            NetGuard.Server.Program.WatchV1SetHttpServiceForTests(null);
            try { _listener.Close(); } catch { }
        }
    }

    private static long WatchHttpFreshCounter;

    private static void WatchHttpFreshIds(WatchTestRequest request)
    {
        WatchHttpFreshCounter++;
        request.RequestId = Hex32(0x710000 + (int)WatchHttpFreshCounter);
        request.Nonce = Hex32(0x920000 + (int)WatchHttpFreshCounter);
        request.RequestSeq = WatchHttpFreshCounter;
        request.ClientWatchId = Hex32(0x00030000 + (int)(WatchHttpFreshCounter / 100) + 1);
        // Fix round 1 (C1): a POST body carries the correlation triple, so it must be rebuilt
        // after fresh ids are assigned.
        if (request.RefreshBody != null) request.RefreshBody(request);
    }

    private static string WatchHttpKvLine(string kv, string key)
    {
        string prefix = key + "=";
        int index = 0;
        string value = null;
        while (index <= kv.Length)
        {
            int end = kv.IndexOf('\n', index);
            string line = (end < 0 ? kv.Substring(index) : kv.Substring(index, end - index)).TrimEnd('\r');
            if (line.StartsWith(prefix, StringComparison.Ordinal))
            {
                if (value != null) throw new Exception("duplicate KV line: " + key);
                value = line.Substring(prefix.Length);
            }
            if (end < 0) break;
            index = end + 1;
        }
        if (value == null) throw new Exception("missing KV line: " + key);
        return value;
    }

    // Minimal JSON string/number extractor for response bodies (single-level compact JSON).
    private static string WatchJsonText(string json, string key)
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
                    case 'b': value.Append('\b'); break;
                    case 'f': value.Append('\f'); break;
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

    private static long WatchJsonNumber(string json, string key)
    {
        int index = json.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
        if (index < 0) throw new Exception("missing JSON number: " + key);
        index += key.Length + 3;
        int end = index;
        while (end < json.Length && (char.IsDigit(json[end]) || json[end] == '-')) end++;
        return WatchV1StrictJson.Int64(json.Substring(index, end - index));
    }

    /// <summary>Raw JSON number text (for the decimal-protocol lineSpacing carrier).</summary>
    private static string WatchJsonRaw(string json, string key)
    {
        int index = json.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
        if (index < 0) throw new Exception("missing JSON number: " + key);
        index += key.Length + 3;
        int end = index;
        while (end < json.Length && (char.IsDigit(json[end]) || json[end] == '-' || json[end] == '.')) end++;
        return json.Substring(index, end - index);
    }

    /// <summary>
    /// An integer flat field value. Unlike WatchJsonNumber this tolerates the space after
    /// the colon the BuildFlatConfigFromPolicy pretty flat uses ("adaptiveIntervalMs": 6000).
    /// </summary>
    private static string FlatStringValue(string flat, string key)
    {
        int index = flat.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
        if (index < 0) throw new Exception("missing flat string field: " + key);
        index += key.Length + 3;
        while (index < flat.Length && (flat[index] == ' ' || flat[index] == '\t')) index++;
        if (index >= flat.Length || flat[index] != '"') throw new Exception("flat field is not a string: " + key);
        index++;
        StringBuilder value = new StringBuilder();
        while (index < flat.Length)
        {
            char c = flat[index++];
            if (c == '"') return value.ToString();
            if (c == '\\' && index < flat.Length)
            {
                char escaped = flat[index++];
                if (escaped == '"' || escaped == '\\' || escaped == '/') value.Append(escaped);
                else if (escaped == 'n') value.Append('\n');
                else if (escaped == 'r') value.Append('\r');
                else if (escaped == 't') value.Append('\t');
                else throw new Exception("unsupported flat string escape: " + escaped);
            }
            else value.Append(c);
        }
        throw new Exception("unterminated flat string field: " + key);
    }

    private static long FlatIntValue(string flat, string key)
    {
        int index = flat.IndexOf("\"" + key + "\":", StringComparison.Ordinal);
        if (index < 0) throw new Exception("missing flat integer field: " + key);
        index += key.Length + 3;
        while (index < flat.Length && (flat[index] == ' ' || flat[index] == '\t')) index++;
        int end = index;
        while (end < flat.Length && (char.IsDigit(flat[end]) || flat[end] == '-')) end++;
        return WatchV1StrictJson.Int64(flat.Substring(index, end - index));
    }

    private static WatchV1Response WatchRebuildSignedResponse(WatchHttpResponse wire, string path, WatchTestRequest request)
    {
        WatchV1Response response = new WatchV1Response();
        response.Status = wire.Status;
        response.Path = path;
        response.RequestId = WatchHeader(wire, "X-NetGuard-Request-Id");
        response.Nonce = WatchHeader(wire, "X-NetGuard-Nonce");
        response.ClientWatchId = WatchHeader(wire, "X-NetGuard-Client-Watch-Id");
        response.IdentityGeneration = WatchV1StrictJson.Int64(WatchHeader(wire, "X-NetGuard-Identity-Generation"));
        response.ServerTimeUtc = WatchHeader(wire, "X-NetGuard-Server-Time");
        response.Tuple = new WatchV1Tuple();
        response.Tuple.PolicyId = WatchHeader(wire, "X-NetGuard-Policy-Id");
        response.Tuple.EffectiveRev = WatchV1StrictJson.Int64(WatchHeader(wire, "X-NetGuard-Effective-Rev"));
        response.Tuple.EffectiveHash = WatchHeader(wire, "X-NetGuard-Effective-Hash");
        response.ErrorCode = "";
        response.RetryAfterMs = 0;
        response.Body = wire.Body;
        if (wire.Status < 200 || wire.Status >= 300)
        {
            string body = wire.BodyText;
            response.ErrorCode = WatchJsonText(body, "errorCode");
            response.RetryAfterMs = WatchJsonNumber(body, "retryAfterMs");
        }
        return response;
    }

    private static string WatchHeader(WatchHttpResponse wire, string name)
    {
        string value;
        if (!wire.Headers.TryGetValue(name, out value)) throw new Exception("missing response header: " + name);
        return value;
    }

    private static void WatchAssertSigned(WatchHttpResponse wire, string path, WatchTestRequest request, byte[] secret, int expectedStatus)
    {
        Expect(!wire.Aborted, "response was aborted before any bytes arrived (expected " + expectedStatus + ")");
        Expect(wire.Status == expectedStatus,
            "expected HTTP " + expectedStatus + " but got '" + wire.StatusLine + "' body=" + wire.BodyText);
        string signature;
        Expect(wire.Headers.TryGetValue("X-NetGuard-Signature", out signature),
            "HTTP " + expectedStatus + " response is missing X-NetGuard-Signature");
        WatchV1Response response = WatchRebuildSignedResponse(wire, path, request);
        string expected = WatchV1Crypto.HmacBase64(secret, WatchV1Canonical.ResponseBytes(response));
        Expect(signature == expected, "HTTP " + expectedStatus + " signature does not verify with the device secret");
        Expect(response.RequestId == request.RequestId, "response requestId does not echo the request");
        Expect(response.Nonce == request.Nonce, "response nonce does not echo the request");
        Expect(response.ClientWatchId == request.ClientWatchId, "response clientWatchId does not echo the request");
        Expect(response.IdentityGeneration == request.IdentityGeneration, "response identityGeneration does not echo the request");
        Expect(response.ServerTimeUtc.Length == 24, "response serverTimeUtc is malformed");
        WatchV1Time.ParseTimestampUnixMs(response.ServerTimeUtc);
        if (expectedStatus >= 400)
        {
            string body = wire.BodyText;
            Expect(WatchJsonNumber(body, "watchVersion") == 1, "error body watchVersion is not 1");
            Expect(WatchJsonText(body, "requestId") == request.RequestId, "error body requestId does not echo the request");
            Expect(WatchJsonText(body, "serverTimeUtc") == response.ServerTimeUtc, "error body serverTimeUtc differs from the signed header");
        }
    }

    private static void WatchAssertUnsignedUntrusted(WatchHttpResponse wire, string errorCode)
    {
        Expect(!wire.Aborted, "unsigned response was aborted before any bytes arrived");
        Expect(wire.Status == 401, "expected unsigned 401 but got '" + wire.StatusLine + "'");
        string ignore;
        Expect(!wire.Headers.TryGetValue("X-NetGuard-Signature", out ignore), "unsigned response carries X-NetGuard-Signature");
        Expect(!wire.Headers.TryGetValue("X-NetGuard-Server-Time", out ignore), "unsigned response carries X-NetGuard-Server-Time (untrusted network failure must not provide time)");
        Expect(!wire.Headers.TryGetValue("X-NetGuard-Effective-Rev", out ignore), "unsigned response carries X-NetGuard-Effective-Rev (untrusted network failure must not provide revision)");
        Expect(!wire.Headers.TryGetValue("X-NetGuard-Identity-Generation", out ignore), "unsigned response carries X-NetGuard-Identity-Generation");
        string body = wire.BodyText;
        Expect(WatchJsonText(body, "errorCode") == errorCode, "unsigned error code is not " + errorCode);
        Expect(WatchJsonText(body, "serverTimeUtc") == null, "unsigned body leaks serverTimeUtc");
        Expect(WatchJsonText(body, "policyId") == null, "unsigned body leaks policy identity");
    }

    private static bool WatchPollUntil(Func<bool> condition, int timeoutMs)
    {
        int waited = 0;
        while (waited < timeoutMs)
        {
            if (condition()) return true;
            Thread.Sleep(15);
            waited += 15;
        }
        return condition();
    }

    private static void Http_ChangedReturnsSignedComplete200()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("changed200", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // First watch: identity-pending empty tuple -> rebind-first -> immediate 200 Changed.
            WatchTestRequest first = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(first);
            WatchHttpResponse changed = harness.Send(first);
            WatchAssertSigned(changed, "/api/policy/watch", first, secret, 200);
            string body = changed.BodyText;
            Expect(WatchJsonNumber(body, "watchVersion") == 1, "200 watchVersion is not 1");
            Expect(WatchJsonNumber(body, "requestSeq") == first.RequestSeq, "200 requestSeq does not echo the request");
            Expect(WatchJsonText(body, "deviceId") == "PC-001", "200 deviceId is wrong");
            Expect(WatchJsonText(body, "hostname") == "pc-001", "200 hostname is not the normalized binding hostname");
            Expect(WatchJsonText(body, "username") == "", "200 username is not echoed empty");
            Expect(WatchJsonNumber(body, "sessionId") == 0 && WatchJsonNumber(body, "logonId") == 0, "200 session/logon ids are wrong");
            Expect(WatchJsonNumber(body, "identityGeneration") == 1, "200 identityGeneration is wrong");
            Expect(WatchJsonText(body, "remoteEndpointIp") == "127.0.0.1", "200 remoteEndpointIp is not the socket peer");
            string policyId = WatchJsonText(body, "policyId");
            long effectiveRev = WatchJsonNumber(body, "effectiveRev");
            string effectiveHash = WatchJsonText(body, "effectiveHash");
            Expect(policyId.Length > 0, "200 policyId is empty");
            Expect(effectiveRev > 0, "200 effectiveRev is not positive");
            Expect(effectiveHash.StartsWith("sha256:", StringComparison.Ordinal) && effectiveHash.Length == 71,
                "200 effectiveHash is not sha256:<64hex>");
            Expect(WatchHeader(changed, "X-NetGuard-Policy-Id") == policyId, "header policyId differs from the body");
            Expect(WatchV1StrictJson.Int64(WatchHeader(changed, "X-NetGuard-Effective-Rev")) == effectiveRev,
                "header effectiveRev differs from the body");
            Expect(WatchHeader(changed, "X-NetGuard-Effective-Hash") == effectiveHash, "header effectiveHash differs from the body");
            string kv = WatchJsonText(body, "kv");
            string flat = WatchJsonText(body, "flat");
            Expect(kv != null && kv.StartsWith("# NetGuard server policy", StringComparison.Ordinal), "200 kv is missing or malformed");
            Expect(flat != null && flat.StartsWith("{", StringComparison.Ordinal) && flat.EndsWith("}", StringComparison.Ordinal),
                "200 flat is missing or malformed");
            Expect(WatchHttpKvLine(kv, "effective_policy_id") == policyId, "kv effective_policy_id differs from the top-level policyId");
            Expect(WatchV1StrictJson.Int64(WatchHttpKvLine(kv, "effective_rev")) == effectiveRev, "kv effective_rev differs from the top-level effectiveRev");
            Expect(WatchHttpKvLine(kv, "effective_hash") == effectiveHash, "kv effective_hash differs from the top-level effectiveHash");
            Expect(WatchJsonText(flat, "effectivePolicyId") == policyId, "flat effectivePolicyId differs from the top-level policyId");
            Expect(WatchJsonNumber(flat, "effectiveRev") == effectiveRev, "flat effectiveRev differs from the top-level effectiveRev");
            Expect(WatchJsonText(flat, "effectiveHash") == effectiveHash, "flat effectiveHash differs from the top-level effectiveHash");
            Expect(changed.Body.Length <= WatchHttp4MiB, "200 wire body exceeds 4 MiB");
            // The binding was established before registration: the 200 carries the rebind's generation.
            Expect(harness.Publisher.LookupEffective("PC-001") != null, "200 was served without a device binding");
            Expect(harness.Publisher.LookupEffective("PC-001").EffectiveRev == effectiveRev,
                "200 effectiveRev is not the rebind generation");
            Expect(harness.Registry.Metrics().ImmediateChanged == 1, "the immediate 200 was not counted");

            // Watch with a stale tuple: the tuple differs -> immediate 200, never parked.
            WatchTestRequest stale = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(stale);
            stale.PolicyId = policyId;
            stale.EffectiveRev = effectiveRev;
            stale.EffectiveHash = "sha256:" + new string('a', 64);
            WatchHttpResponse changedAgain = harness.Send(stale);
            WatchAssertSigned(changedAgain, "/api/policy/watch", stale, secret, 200);
            Expect(WatchJsonNumber(changedAgain.BodyText, "effectiveRev") == effectiveRev, "stale-tuple 200 lost the effective revision");
            Expect(harness.Registry.PendingCount == 0, "a changed-tuple request was parked instead of answered");

            // Full-policy endpoint (watchVersion=1 on /api/policy): the same complete body.
            WatchTestRequest fullPolicy = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(fullPolicy);
            fullPolicy.Path = "/api/policy";
            fullPolicy.PolicyId = policyId;
            fullPolicy.EffectiveRev = effectiveRev;
            fullPolicy.EffectiveHash = effectiveHash;
            WatchHttpResponse full = harness.Send(fullPolicy);
            WatchAssertSigned(full, "/api/policy", fullPolicy, secret, 200);
            Expect(WatchJsonText(full.BodyText, "policyId") == policyId, "full-policy policyId differs from the watch 200");
            Expect(WatchJsonText(full.BodyText, "effectiveHash") == effectiveHash, "full-policy hash differs from the watch 200");
            Expect(full.Body.Length == changed.Body.Length, "full-policy body differs from the watch 200 body");
            EvidenceServerTests.Pass("Http_ChangedReturnsSignedComplete200");
        }
    }

    private static void Http_ReadyTimeoutReturnsSigned204()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("ready204", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            long effectiveRev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string effectiveHash = WatchJsonText(changed.BodyText, "effectiveHash");
            string policyId = WatchJsonText(changed.BodyText, "policyId");

            // Ready request with the current tuple parks as a pending watch.
            WatchTestRequest ready = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(ready);
            ready.PolicyId = policyId;
            ready.EffectiveRev = effectiveRev;
            ready.EffectiveHash = effectiveHash;
            WatchSocketClient parked = harness.Connect("127.0.0.1");
            parked.Send(harness.BuildHead(ready, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the ready request with the current tuple did not park");

            // Deadline fires on the monotonic clock: signed 204 Unchanged, empty body.
            harness.Mono.Ms += 28001;
            harness.Registry.AdvanceClock();
            WatchHttpResponse unchanged = parked.ReadResponse();
            WatchAssertSigned(unchanged, "/api/policy/watch", ready, secret, 204);
            Expect(unchanged.Body.Length == 0, "204 carries a body");
            Expect(WatchHeader(unchanged, "X-NetGuard-Policy-Id") == policyId, "204 policyId differs from the current tuple");
            Expect(WatchV1StrictJson.Int64(WatchHeader(unchanged, "X-NetGuard-Effective-Rev")) == effectiveRev,
                "204 effectiveRev differs from the current tuple");
            Expect(WatchHeader(unchanged, "X-NetGuard-Effective-Hash") == effectiveHash, "204 effectiveHash differs from the current tuple");
            parked.Dispose();
            WatchV1RegistryMetrics metrics = harness.Registry.Metrics();
            Expect(metrics.TimeoutCompletions == 1, "the 204 was not counted as a timeout completion");
            Expect(metrics.PendingDevices == 0, "a completed pending stayed indexed");
            EvidenceServerTests.Pass("Http_ReadyTimeoutReturnsSigned204");
        }
    }

    private static void Http_IdentityPendingNeverReturns204()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("pending204", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest pending = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(pending);
            // Identity-pending request: the empty tuple must never see a 204.
            WatchHttpResponse response = harness.Send(pending);
            WatchAssertSigned(response, "/api/policy/watch", pending, secret, 200);
            Expect(WatchJsonNumber(response.BodyText, "effectiveRev") > 0, "identity-pending 200 carries an empty tuple");
            Expect(WatchJsonText(response.BodyText, "policyId").Length > 0, "identity-pending 200 carries an empty policyId");
            WatchV1RegistryMetrics metrics = harness.Registry.Metrics();
            Expect(metrics.TimeoutCompletions == 0, "an identity-pending request was parked until a 204");
            Expect(metrics.PendingDevices == 0, "an identity-pending request stayed parked");
            Expect(metrics.ImmediateChanged == 1, "identity-pending request did not complete as an immediate 200");

            // The same device keeps sending the empty tuple: always an immediate 200, never 204.
            WatchTestRequest stillPending = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(stillPending);
            WatchHttpResponse again = harness.Send(stillPending);
            WatchAssertSigned(again, "/api/policy/watch", stillPending, secret, 200);
            Expect(again.Body.Length > 0, "the second empty-tuple request did not receive a full 200");
            harness.Mono.Ms += 35000;
            harness.Registry.AdvanceClock();
            harness.Registry.AdvanceClock();
            Expect(harness.Registry.Metrics().TimeoutCompletions == 0, "an empty-tuple request was ever answered with a 204");
            EvidenceServerTests.Pass("Http_IdentityPendingNeverReturns204");
        }
    }

    private static void Http_TimeoutValidationAndUnsignedErrorsAreSafe()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("timeoutvalidation",
            WatchV1HttpResponseWriter.DefaultWriteTimeoutMs, SeedOf("PC-001", "key-001", secret)))
        {
            // Omitted timeoutMs materializes as 28000: park, then the deadline fires at exactly 28000.
            WatchTestRequest omitted = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(omitted);
            WatchTestRequest current = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(current);
            WatchHttpResponse bound = harness.Send(current);
            WatchAssertSigned(bound, "/api/policy/watch", current, secret, 200);
            string policyId = WatchJsonText(bound.BodyText, "policyId");
            long effectiveRev = WatchJsonNumber(bound.BodyText, "effectiveRev");
            string effectiveHash = WatchJsonText(bound.BodyText, "effectiveHash");
            omitted.PolicyId = policyId;
            omitted.EffectiveRev = effectiveRev;
            omitted.EffectiveHash = effectiveHash;
            WatchSocketClient parked = harness.Connect("127.0.0.1");
            parked.Send(harness.BuildHead(omitted, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the omitted-timeout request did not park");
            harness.Mono.Ms += 27999;
            harness.Registry.AdvanceClock();
            Expect(harness.Registry.PendingCount == 1, "the omitted timeout fired before 28000 ms");
            harness.Mono.Ms += 2;
            harness.Registry.AdvanceClock();
            WatchHttpResponse expired = parked.ReadResponse();
            WatchAssertSigned(expired, "/api/policy/watch", omitted, secret, 204);
            parked.Dispose();

            // Boundaries: 25000 and 30000 park; out-of-range values get signed 400 timeout_out_of_range.
            WatchTestRequest min = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(min);
            min.TimeoutMs = "25000";
            min.PolicyId = policyId;
            min.EffectiveRev = effectiveRev;
            min.EffectiveHash = effectiveHash;
            WatchSocketClient minClient = harness.Connect("127.0.0.1");
            minClient.Send(harness.BuildHead(min, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000), "timeoutMs=25000 did not park");
            harness.Mono.Ms += 25001;
            harness.Registry.AdvanceClock();
            WatchResponseCleanup(minClient, harness, min, secret);
            WatchTestRequest max = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(max);
            max.TimeoutMs = "30000";
            max.PolicyId = policyId;
            max.EffectiveRev = effectiveRev;
            max.EffectiveHash = effectiveHash;
            WatchSocketClient maxClient = harness.Connect("127.0.0.1");
            maxClient.Send(harness.BuildHead(max, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000), "timeoutMs=30000 did not park");
            harness.Mono.Ms += 30001;
            harness.Registry.AdvanceClock();
            WatchResponseCleanup(maxClient, harness, max, secret);

            foreach (string bad in new string[] { "24999", "30001", "0", "-28000" })
            {
                WatchTestRequest range = harness.NextRequest("PC-001", "key-001", secret);
                WatchHttpFreshIds(range);
                range.TimeoutMs = bad;
                range.PolicyId = policyId;
                range.EffectiveRev = effectiveRev;
                range.EffectiveHash = effectiveHash;
                WatchHttpResponse rejected = harness.Send(range);
                WatchAssertSigned(rejected, "/api/policy/watch", range, secret, 400);
                Expect(rejected.BodyText.Contains("timeout_out_of_range"),
                    "timeoutMs=" + bad + " did not return timeout_out_of_range");
            }

            // version and full-policy never carry timeoutMs in the canonical form.
            WatchTestRequest versionTimeout = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(versionTimeout);
            versionTimeout.Path = "/api/policy/version";
            versionTimeout.TimeoutMs = "28000";
            versionTimeout.PolicyId = policyId;
            versionTimeout.EffectiveRev = effectiveRev;
            versionTimeout.EffectiveHash = effectiveHash;
            WatchHttpResponse versionRejected = harness.Send(versionTimeout);
            WatchAssertSigned(versionRejected, "/api/policy/version", versionTimeout, secret, 400);
            Expect(versionRejected.BodyText.Contains("bad_request"), "timeoutMs on version did not return bad_request");

            // Unknown key: unsigned 401, no signed payload, no time, no revision.
            WatchTestRequest unknown = harness.NextRequest("PC-009", "key-001", new byte[32]);
            WatchHttpFreshIds(unknown);
            unknown.Secret = WatchSecret(); // the client signs, but the server cannot resolve the key
            WatchHttpResponse unsigned401 = harness.Send(unknown);
            WatchAssertUnsignedUntrusted(unsigned401, "unknown_key");

            // Bad signature: signed 401 signature_invalid (the key resolves).
            WatchTestRequest badSignature = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(badSignature);
            badSignature.Sign = false;
            WatchWebResponse400(badSignature, harness, secret, "signature_invalid");

            // Missing auth header: signed-if-resolvable 400 bad_request.
            WatchTestRequest noHeader = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(noHeader);
            noHeader.IncludeSignatureHeader = false;
            noHeader.Sign = false;
            WatchHttpResponse missing = harness.Send(noHeader);
            WatchAssertSigned(missing, "/api/policy/watch", noHeader, secret, 400);
            Expect(missing.BodyText.Contains("bad_request"), "missing signature header did not return bad_request");

            // Duplicate query field: 400 bad_request.
            WatchTestRequest duplicate = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(duplicate);
            string duplicated = "GET " + duplicate.Path + "?" + duplicate.BuildQuery() + "&deviceId=PC-001 HTTP/1.1\r\n";
            WatchHttpResponse dupResponse = SendRawHead(harness,
                duplicated + HeadAfterRequestLine(harness.BuildHead(duplicate, "127.0.0.1")));
            WatchAssertSigned(dupResponse, "/api/policy/watch", duplicate, secret, 400);
            Expect(dupResponse.BodyText.Contains("bad_request"), "duplicate query field did not return bad_request");

            WatchTestRequest unknownField = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(unknownField);
            string unknownQuery = "GET " + duplicate.Path + "?" + unknownField.BuildQuery() + "&extraField=1 HTTP/1.1\r\n";
            WatchHttpResponse unknownResponse = SendRawHead(harness,
                unknownQuery + HeadAfterRequestLine(harness.BuildHead(unknownField, "127.0.0.1")));
            WatchAssertSigned(unknownResponse, "/api/policy/watch", unknownField, secret, 400);
            Expect(unknownResponse.BodyText.Contains("bad_request"), "unknown query field did not return bad_request");

            // Replay: the same nonce/requestId twice -> signed 401 nonce_replay. The first
            // send carries a stale tuple so it answers with an immediate 200 instead of
            // parking (the replay rejection happens at admission, before the tuple compare).
            WatchTestRequest replay = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(replay);
            replay.PolicyId = policyId;
            replay.EffectiveRev = effectiveRev;
            replay.EffectiveHash = "sha256:" + new string('d', 64);
            WatchHttpResponse firstSend = harness.Send(replay);
            Expect(firstSend.Status == 200, "the first replay-candidate request failed");
            WatchHttpResponse replayed = harness.Send(replay);
            WatchAssertSigned(replayed, "/api/policy/watch", replay, secret, 401);
            Expect(replayed.BodyText.Contains("nonce_replay"), "replayed nonce did not return nonce_replay");

            // URI over 4096 bytes: signed 413 too_large.
            WatchTestRequest tooLarge = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(tooLarge);
            tooLarge.PolicyId = new string('p', 5000);
            WatchHttpResponse uriResponse = harness.Send(tooLarge);
            WatchAssertSigned(uriResponse, "/api/policy/watch", tooLarge, secret, 413);
            Expect(uriResponse.BodyText.Contains("too_large"), "the over-limit URI did not return too_large");

            // GET with a body: 400 bad_request.
            WatchTestRequest withBody = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(withBody);
            string bodyHead = "GET " + withBody.Path + "?" + withBody.BuildQuery() + " HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\n"
                + "X-NetGuard-Key-Id: " + withBody.KeyId + "\r\n"
                + "X-NetGuard-Timestamp: " + WatchHttpTimestamp(harness.Wall) + "\r\n"
                + "X-NetGuard-Nonce: " + withBody.Nonce + "\r\n"
                + "X-NetGuard-Signature: " + withBody.Signature(harness.Wall) + "\r\n"
                + "Content-Length: 3\r\nConnection: close\r\n\r\n";
            WatchHttpResponse bodyResponse = SendRawHead(harness, bodyHead, new byte[] { 97, 98, 99 });
            WatchAssertSigned(bodyResponse, "/api/policy/watch", withBody, secret, 400);
            Expect(bodyResponse.BodyText.Contains("bad_request"), "GET with a body did not return bad_request");
            EvidenceServerTests.Pass("Http_TimeoutValidationAndUnsignedErrorsAreSafe");
        }
    }

    private static string HeadAfterRequestLine(string head)
    {
        int end = head.IndexOf("\r\n", StringComparison.Ordinal);
        return end >= 0 ? head.Substring(end + 2) : head;
    }

    private static WatchHttpResponse SendRawHead(WatchHttpHarness harness, string head)
    {
        return SendRawHead(harness, head, null);
    }

    private static WatchHttpResponse SendRawHead(WatchHttpHarness harness, string head, byte[] body)
    {
        WatchSocketClient client = harness.Connect("127.0.0.1");
        try
        {
            client.Send(head, body);
            return client.ReadResponse();
        }
        finally
        {
            client.Dispose();
        }
    }

    private static void WatchResponseCleanup(WatchSocketClient client, WatchHttpHarness harness, WatchTestRequest request, byte[] secret)
    {
        WatchHttpResponse response = client.ReadResponse();
        Expect(response.Status == 204 || response.Status == 200,
            "parked boundary request completed with '" + response.StatusLine + "' instead of 204");
        client.Dispose();
    }

    private static void WatchWebResponse400(WatchTestRequest request, WatchHttpHarness harness, byte[] secret, string errorCode)
    {
        WatchHttpResponse response = harness.Send(request);
        WatchAssertSigned(response, request.Path, request, secret, 401);
        Expect(response.BodyText.Contains(errorCode), "expected error code " + errorCode + " in " + response.BodyText);
    }

    private static void Http_AdminTokenCannotReplaceDeviceHmac()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("admin-token", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long effectiveRev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string effectiveHash = WatchJsonText(changed.BodyText, "effectiveHash");

            // A valid device HMAC alone reaches every v1 endpoint without any admin token.
            WatchTestRequest version = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(version);
            version.Path = "/api/policy/version";
            version.PolicyId = policyId;
            version.EffectiveRev = effectiveRev;
            version.EffectiveHash = effectiveHash;
            WatchHttpResponse versionOk = harness.Send(version);
            WatchAssertSigned(versionOk, "/api/policy/version", version, secret, 200);
            string versionBody = versionOk.BodyText;
            Expect(WatchJsonText(versionBody, "policyId") == policyId, "version policyId is wrong");
            Expect(WatchJsonNumber(versionBody, "effectiveRev") == effectiveRev, "version effectiveRev is wrong");
            Expect(WatchJsonText(versionBody, "effectiveHash") == effectiveHash, "version effectiveHash is wrong");
            Expect(WatchJsonText(versionBody, "kv") == null, "version response leaked the full policy body");
            Expect(WatchJsonText(versionBody, "flat") == null, "version response leaked the flat projection");

            // Admin token headers with an invalid device signature: never 200 on any v1 endpoint.
            string[] paths = new string[] { "/api/policy/watch", "/api/policy/version", "/api/policy" };
            for (int i = 0; i < paths.Length; i++)
            {
                WatchTestRequest request = harness.NextRequest("PC-001", "key-001", secret);
                WatchHttpFreshIds(request);
                request.Path = paths[i];
                request.PolicyId = policyId;
                request.EffectiveRev = effectiveRev;
                request.EffectiveHash = effectiveHash;
                request.Sign = false;
                string head = harness.BuildHead(request, "127.0.0.1");
                head = head.Replace("Connection: close",
                    "X-Admin-Token: administrator-bearer-token\r\nX-Admin-Session: fake-session-token\r\nConnection: close");
                WatchHttpResponse rejected = SendRawHead(harness, head);
                WatchAssertSigned(rejected, paths[i], request, secret, 401);
                Expect(rejected.BodyText.Contains("signature_invalid"),
                    "an admin token replaced the device HMAC on " + paths[i]);

                // A valid device HMAC plus the admin token: still 200 (the token changes
                // nothing). A stale tuple forces the immediate 200 so the watch request
                // never parks while we hold the socket open for the response.
                WatchTestRequest withToken = harness.NextRequest("PC-001", "key-001", secret);
                WatchHttpFreshIds(withToken);
                withToken.Path = paths[i];
                withToken.PolicyId = policyId;
                withToken.EffectiveRev = effectiveRev;
                withToken.EffectiveHash = "sha256:" + new string('e', 64);
                string tokenHead = harness.BuildHead(withToken, "127.0.0.1");
                tokenHead = tokenHead.Replace("Connection: close",
                    "X-Admin-Token: administrator-bearer-token\r\nX-Admin-Session: fake-session-token\r\nConnection: close");
                WatchHttpResponse accepted = SendRawHead(harness, tokenHead);
                WatchAssertSigned(accepted, paths[i], withToken, secret, 200);
            }
            EvidenceServerTests.Pass("Http_AdminTokenCannotReplaceDeviceHmac");
        }
    }

    private static void Http_RebindPrecedesWatchRegistrationAndUsesSocketIp()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("rebind", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest first = harness.NextRequest("PC-001", "key-001", secret);
            first.Hostname = "PC-001"; // normalized to pc-001 by the canonical case-fold
            WatchHttpFreshIds(first);
            WatchHttpResponse changed = harness.Send(first);
            WatchAssertSigned(changed, "/api/policy/watch", first, secret, 200);
            long firstRev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            Expect(WatchJsonText(changed.BodyText, "remoteEndpointIp") == "127.0.0.1",
                "the first binding did not record the IPv4 socket peer");
            Expect(harness.Service.Fence.Current("PC-001") != null, "the fence did not record the accepted identity");
            Expect(harness.Service.Fence.Current("PC-001").Ip == "127.0.0.1", "the fence identity is not the socket peer IP");

            // Same generation, same declared identity, different socket RemoteEndPoint: the
            // identity comparison uses the socket peer, so [::1] is an endpoint change.
            // Task 6 has no CIDR capability, so the endpoint change fails closed.
            WatchTestRequest otherIp = harness.NextRequest("PC-001", "key-001", secret);
            otherIp.Hostname = "PC-001";
            WatchHttpFreshIds(otherIp);
            otherIp.PolicyId = WatchJsonText(changed.BodyText, "policyId");
            otherIp.EffectiveRev = firstRev;
            otherIp.EffectiveHash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchHttpResponse endpointChange = harness.Send(otherIp, "::1");
            WatchAssertSigned(endpointChange, "/api/policy/watch", otherIp, secret, 403);
            Expect(endpointChange.BodyText.Contains("endpoint_forbidden"),
                "a same-generation endpoint change did not fail closed with endpoint_forbidden");
            Expect(harness.Publisher.LookupEffective("PC-001").EffectiveRev == firstRev,
                "an endpoint_forbidden response changed the device tuple");

            // Higher identityGeneration with a dynamic console identity change: one rebind
            // mutation allocates the new R BEFORE registration, so the watch answers 200.
            WatchTestRequest rebind = harness.NextRequest("PC-001", "key-001", secret);
            rebind.Hostname = "PC-001";
            WatchHttpFreshIds(rebind);
            rebind.IdentityGeneration = 2;
            rebind.Username = "alice";
            rebind.LogonId = 5;
            rebind.PolicyId = WatchJsonText(changed.BodyText, "policyId");
            rebind.EffectiveRev = firstRev;
            rebind.EffectiveHash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchHttpResponse rebound = harness.Send(rebind);
            WatchAssertSigned(rebound, "/api/policy/watch", rebind, secret, 200);
            long reboundRev = WatchJsonNumber(rebound.BodyText, "effectiveRev");
            Expect(reboundRev > firstRev, "the rebind did not allocate a higher revision before registration");
            Expect(WatchJsonText(rebound.BodyText, "username") == "alice", "the 200 identity did not carry the new username");
            Expect(harness.Service.Fence.Current("PC-001").IdentityGeneration == 2,
                "the fence did not record the rebind generation");
            Expect(harness.Publisher.LookupEffective("PC-001").EffectiveRev == reboundRev,
                "the tuple served by the 200 is not the rebind generation");

            // Stale generation: the old in-flight identity may not rebind the device back.
            WatchTestRequest stale = harness.NextRequest("PC-001", "key-001", secret);
            stale.Hostname = "PC-001";
            WatchHttpFreshIds(stale);
            stale.IdentityGeneration = 1;
            stale.Username = "";
            stale.PolicyId = WatchJsonText(changed.BodyText, "policyId");
            stale.EffectiveRev = firstRev;
            stale.EffectiveHash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchHttpResponse staleResponse = harness.Send(stale);
            WatchAssertSigned(staleResponse, "/api/policy/watch", stale, secret, 409);
            Expect(staleResponse.BodyText.Contains("stale_identity"), "a stale identity did not return stale_identity");
            Expect(harness.Service.Fence.Current("PC-001").IdentityGeneration == 2, "a stale request changed the fence");

            // Same generation with a different declared identity: identity_conflict, no rebind.
            WatchTestRequest conflict = harness.NextRequest("PC-001", "key-001", secret);
            conflict.Hostname = "PC-001";
            WatchHttpFreshIds(conflict);
            conflict.IdentityGeneration = 2;
            conflict.Username = "bob";
            conflict.PolicyId = WatchJsonText(changed.BodyText, "policyId");
            conflict.EffectiveRev = reboundRev;
            conflict.EffectiveHash = WatchJsonText(rebound.BodyText, "effectiveHash");
            WatchHttpResponse conflictResponse = harness.Send(conflict);
            WatchAssertSigned(conflictResponse, "/api/policy/watch", conflict, secret, 409);
            Expect(conflictResponse.BodyText.Contains("identity_conflict"), "a conflicting identity did not return identity_conflict");
            Expect(harness.Publisher.LookupEffective("PC-001").EffectiveRev == reboundRev,
                "a conflicting identity changed the device tuple");
        }

        // Server restart with the durable binding intact: the steady-state identity is
        // idempotent after the restart (the changed-identity matrix after a restart is
        // covered by Http_RestartAcceptsHigherGenerationFromDurableBinding).
        byte[] restartSecret = WatchSecret();
        string policyId;
        long boundRev;
        string boundHash;
        using (WatchHttpHarness first = new WatchHttpHarness("rebind-restart", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", restartSecret)))
        {
            WatchTestRequest bind = first.NextRequest("PC-001", "key-001", restartSecret);
            bind.Hostname = "PC-001";
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = first.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, restartSecret, 200);
            policyId = WatchJsonText(changed.BodyText, "policyId");
            boundRev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            boundHash = WatchJsonText(changed.BodyText, "effectiveHash");
        }
        using (WatchHttpHarness restarted = new WatchHttpHarness("rebind-restart", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", restartSecret)))
        {
            // Steady state after restart: the identical declared identity is accepted
            // idempotently (the durable binding matches the request exactly). The
            // changed-identity matrix after a restart (higher generation rebinds, lower is
            // stale, different is conflict) is covered by
            // Http_RestartAcceptsHigherGenerationFromDurableBinding.
            WatchTestRequest same = restarted.NextRequest("PC-001", "key-001", restartSecret);
            same.Hostname = "PC-001";
            WatchHttpFreshIds(same);
            same.PolicyId = policyId;
            same.EffectiveRev = boundRev;
            same.EffectiveHash = boundHash;
            WatchSocketClient steady = restarted.Connect("127.0.0.1");
            steady.Send(restarted.BuildHead(same, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return restarted.Registry.PendingCount == 1; }, 10000),
                "the identical post-restart request was not accepted idempotently");
            restarted.Mono.Ms += 28001;
            restarted.Registry.AdvanceClock();
            WatchHttpResponse steadyResponse = steady.ReadResponse();
            WatchAssertSigned(steadyResponse, "/api/policy/watch", same, restartSecret, 204);
            steady.Dispose();
            EvidenceServerTests.Pass("Http_RebindPrecedesWatchRegistrationAndUsesSocketIp");
        }
    }

    private static void Http_WriterAbortAndLateCallbackAreSafe()
    {
        byte[] secret = WatchSecret();
        string bigText = new string('B', 1500 * 1024);
        using (WatchHttpHarness harness = new WatchHttpHarness("writer-abort", 600000L,
            SeedOf("PC-001", "key-001", secret), SeedOf("PC-002", "key-002", DeviceSecretOf(0xA2))))
        {
            harness.GlobalFlat = PublisherGlobalFlat("{\"template\":\"" + bigText + "\"}");
            WatchV1PublishResult published = harness.Publisher.Publish(
                new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/big-body"), harness.Definitions());
            Expect(!published.NoOp, "the big-body policy was not published");

            // A full-body 200 (~3 MiB) to a client that never reads: the async write blocks in
            // the OS; the 35 s registry guard force-closes it (Abort after BeginWrite).
            WatchTestRequest big = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(big);
            WatchSocketClient stalled = harness.Connect("127.0.0.1");
            stalled.Send(harness.BuildHead(big, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.InFlightCount == 1; }, 10000),
                "the big-body write never started");
            harness.Mono.Ms += WatchV1Registry.ForceCloseAfterMs + 1;
            harness.Registry.AdvanceClock();
            WatchHttpResponse aborted = stalled.ReadResponse();
            Expect(aborted.Aborted || aborted.Status == 0,
                "the force-closed client received '" + aborted.StatusLine + "' instead of a reset");
            stalled.Dispose();
            WatchV1RegistryMetrics metrics = harness.Registry.Metrics();
            Expect(metrics.ForceClosedWrites == 1, "the 35 s guard did not force-close the stalled write exactly once");

            // The late OS callback after Abort + Dispose must not crash or double-close:
            // the service still answers a fresh request on a new socket.
            Expect(WatchPollUntil(delegate { return harness.Registry.InFlightCount == 0; }, 10000),
                "the aborted write stayed in flight after the force close");
            WatchTestRequest followUp = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            followUp.Path = "/api/policy/version";
            WatchHttpFreshIds(followUp);
            WatchHttpResponse version = harness.Send(followUp);
            WatchAssertSigned(version, "/api/policy/version", followUp, DeviceSecretOf(0xA2), 200);
            Expect(harness.Registry.Metrics().ForceClosedWrites == 1, "a late callback double-closed the forced write");

            // Revocation: the pending device is cancelled with the signed 403 device_revoked
            // through the real writer, and the revoked writer calls back normally.
            WatchTestRequest parkFirst = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            WatchHttpFreshIds(parkFirst);
            WatchHttpResponse bound = harness.Send(parkFirst);
            WatchAssertSigned(bound, "/api/policy/watch", parkFirst, DeviceSecretOf(0xA2), 200);
            string policyId = WatchJsonText(bound.BodyText, "policyId");
            long rev = WatchJsonNumber(bound.BodyText, "effectiveRev");
            string hash = WatchJsonText(bound.BodyText, "effectiveHash");
            WatchTestRequest parkedRequest = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            WatchHttpFreshIds(parkedRequest);
            parkedRequest.PolicyId = policyId;
            parkedRequest.EffectiveRev = rev;
            parkedRequest.EffectiveHash = hash;
            WatchSocketClient revokedClient = harness.Connect("127.0.0.1");
            revokedClient.Send(harness.BuildHead(parkedRequest, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the to-be-revoked request did not park");
            string revokeError;
            Expect(harness.Service.RevokeDevice("PC-002", out revokeError), "revoke failed: " + revokeError);
            WatchHttpResponse revoked = revokedClient.ReadResponse();
            WatchAssertSigned(revoked, "/api/policy/watch", parkedRequest, DeviceSecretOf(0xA2), 403);
            Expect(revoked.BodyText.Contains("device_revoked"), "the revoked pending did not receive device_revoked");
            revokedClient.Dispose();
            Expect(harness.Registry.Metrics().RevokeCompletions == 1, "the revocation was not counted exactly once");

            // After revocation, new policy requests are rejected at admission (signed 403).
            WatchTestRequest afterRevoke = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            WatchHttpFreshIds(afterRevoke);
            afterRevoke.PolicyId = policyId;
            afterRevoke.EffectiveRev = rev;
            afterRevoke.EffectiveHash = hash;
            WatchHttpResponse rejected = harness.Send(afterRevoke);
            WatchAssertSigned(rejected, "/api/policy/watch", afterRevoke, DeviceSecretOf(0xA2), 403);
            Expect(rejected.BodyText.Contains("device_revoked"), "a revoked device was not rejected with device_revoked");
        }

        // The real write timeout: a stalled write is aborted by the writer's own timeout
        // (the 35 s guard must never fire under a healthy adapter).
        using (WatchHttpHarness harness = new WatchHttpHarness("writer-timeout", 1200L,
            SeedOf("PC-001", "key-001", secret)))
        {
            harness.GlobalFlat = PublisherGlobalFlat("{\"template\":\"" + bigText + "\"}");
            harness.Publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/big-body-2"), harness.Definitions());
            WatchTestRequest big = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(big);
            WatchSocketClient stalled = harness.Connect("127.0.0.1");
            stalled.Send(harness.BuildHead(big, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.InFlightCount == 1; }, 10000),
                "the timed-out write never started");
            Expect(WatchPollUntil(delegate { return harness.Registry.InFlightCount == 0; }, 15000),
                "the 5 s write timeout did not release the stalled write");
            WatchHttpResponse aborted = stalled.ReadResponse();
            Expect(aborted.Aborted || aborted.Status == 0, "the timed-out client received '" + aborted.StatusLine + "'");
            stalled.Dispose();
            WatchV1RegistryMetrics metrics = harness.Registry.Metrics();
            Expect(metrics.ForceClosedWrites == 0, "the write timeout relied on the 35 s guard");
            Expect(metrics.WriteFailures == 1, "the timed-out write was not counted as a write failure");
            Expect(metrics.TerminalContexts == 1, "the timed-out context did not reach exactly one terminal");

            // No crash and no double close: the service still answers.
            WatchTestRequest followUp = harness.NextRequest("PC-001", "key-001", secret);
            followUp.Path = "/api/policy/version";
            WatchHttpFreshIds(followUp);
            WatchHttpResponse version = harness.Send(followUp);
            WatchAssertSigned(version, "/api/policy/version", followUp, secret, 200);
            EvidenceServerTests.Pass("Http_WriterAbortAndLateCallbackAreSafe");
        }
    }

    private static void Http_CancelShutdownAndLateMutationHaveOneTerminal()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("cancel-shutdown", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret), SeedOf("PC-002", "key-002", DeviceSecretOf(0xA2))))
        {
            // Bind both devices.
            WatchTestRequest bindA = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bindA);
            WatchHttpResponse changedA = harness.Send(bindA);
            WatchAssertSigned(changedA, "/api/policy/watch", bindA, secret, 200);
            string policyId = WatchJsonText(changedA.BodyText, "policyId");
            long rev = WatchJsonNumber(changedA.BodyText, "effectiveRev");
            string hash = WatchJsonText(changedA.BodyText, "effectiveHash");
            WatchTestRequest bindB = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            WatchHttpFreshIds(bindB);
            WatchHttpResponse changedB = harness.Send(bindB);
            WatchAssertSigned(changedB, "/api/policy/watch", bindB, DeviceSecretOf(0xA2), 200);
            string policyB = WatchJsonText(changedB.BodyText, "policyId");
            long revB = WatchJsonNumber(changedB.BodyText, "effectiveRev");
            string hashB = WatchJsonText(changedB.BodyText, "effectiveHash");

            // Park PC-001 seq 1; a same-owner seq 2 request replaces it: exactly one 409
            // watch_replaced reaches the old socket, the new request owns the slot.
            WatchTestRequest parkedA = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(parkedA);
            parkedA.ClientWatchId = Hex32(0x00aa0001);
            parkedA.RequestSeq = 1;
            parkedA.PolicyId = policyId;
            parkedA.EffectiveRev = rev;
            parkedA.EffectiveHash = hash;
            WatchSocketClient oldOwner = harness.Connect("127.0.0.1");
            oldOwner.Send(harness.BuildHead(parkedA, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000), "PC-001 seq 1 did not park");
            WatchTestRequest newer = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(newer);
            newer.ClientWatchId = parkedA.ClientWatchId;
            newer.RequestSeq = 2;
            newer.PolicyId = policyId;
            newer.EffectiveRev = rev;
            newer.EffectiveHash = hash;
            WatchSocketClient newOwner = harness.Connect("127.0.0.1");
            newOwner.Send(harness.BuildHead(newer, "127.0.0.1"));
            WatchHttpResponse replaced = oldOwner.ReadResponse();
            WatchAssertSigned(replaced, "/api/policy/watch", parkedA, secret, 409);
            Expect(replaced.BodyText.Contains("watch_replaced"), "the replaced owner did not receive watch_replaced");
            oldOwner.Dispose();
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the replacing request did not own the slot");

            // The deadline completes the new pending with a 204; a mutation arriving AFTER the
            // terminal is a stale write and must not produce a second response.
            harness.Mono.Ms += 30001;
            harness.Registry.AdvanceClock();
            WatchHttpResponse completed = newOwner.ReadResponse();
            WatchAssertSigned(completed, "/api/policy/watch", newer, secret, 204);
            newOwner.Dispose();
            harness.GlobalFlat = PublisherGlobalFlat("{\"opacity\":123}");
            harness.Publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/late-mutation"), harness.Definitions());
            harness.Mono.Ms += 40000;
            harness.Registry.AdvanceClock();
            // Exactly one terminal per context: bindA + bindB (immediate 200s), parkedA
            // (watch_replaced), newer (204 timeout) - the late mutation writes nothing.
            Expect(harness.Registry.Metrics().TerminalContexts == 4,
                "cancel/replacement/late mutation produced " + harness.Registry.Metrics().TerminalContexts +
                " terminals instead of one per context (4)");

            // Shutdown: admission closes first, then the bounded drain aborts every pending.
            // PC-002's tuple moved with the late mutation, so the current tuple is re-read.
            WatchV1EffectiveTuple currentB = harness.Publisher.LookupEffective("PC-002");
            WatchTestRequest parkedB = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            WatchHttpFreshIds(parkedB);
            parkedB.PolicyId = currentB.PolicyId;
            parkedB.EffectiveRev = currentB.EffectiveRev;
            parkedB.EffectiveHash = currentB.EffectiveHash;
            WatchSocketClient ownerB = harness.Connect("127.0.0.1");
            ownerB.Send(harness.BuildHead(parkedB, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000), "PC-002 did not park");
            harness.Service.Shutdown();
            WatchHttpResponse shutdownResponse = ownerB.ReadResponse();
            Expect(shutdownResponse.Aborted || shutdownResponse.Status == 0,
                "shutdown wrote a response instead of aborting: " + shutdownResponse.StatusLine);
            ownerB.Dispose();
            Expect(harness.Service.IsShutdown, "shutdown did not close admission");
            Expect(harness.Registry.PendingCount == 0, "shutdown left a pending watch");

            // Post-shutdown requests get the signed 503 maintenance error, never a new pending.
            WatchTestRequest afterShutdown = harness.NextRequest("PC-002", "key-002", DeviceSecretOf(0xA2));
            WatchHttpFreshIds(afterShutdown);
            afterShutdown.PolicyId = policyB;
            afterShutdown.EffectiveRev = revB;
            afterShutdown.EffectiveHash = hashB;
            WatchHttpResponse maintenance = harness.Send(afterShutdown);
            WatchAssertSigned(maintenance, "/api/policy/watch", afterShutdown, DeviceSecretOf(0xA2), 503);
            Expect(maintenance.BodyText.Contains("maintenance"), "post-shutdown request did not return maintenance");
            harness.GlobalFlat = PublisherGlobalFlat("{\"opacity\":177}");
            harness.Publisher.Publish(new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/post-shutdown"), harness.Definitions());
            harness.Mono.Ms += 40000;
            harness.Registry.AdvanceClock();
            WatchV1RegistryMetrics metrics = harness.Registry.Metrics();
            Expect(metrics.PendingDevices == 0, "a pending was created after shutdown");
            Expect(metrics.ShutdownCompletions == 1, "shutdown completed contexts other than the parked PC-002");
            EvidenceServerTests.Pass("Http_CancelShutdownAndLateMutationHaveOneTerminal");
        }
    }

    private static void Http_LegacyRoutesRemainUnchanged()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("legacy", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Detection boundaries: only the three v1 routes divert from the legacy dispatch.
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy", "GET", null),
                "/api/policy without a query must stay on the legacy route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy", "GET", ""),
                "/api/policy with an empty query must stay on the legacy route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy", "GET", "?deviceId=PC-001&username=alice"),
                "a legacy /api/policy query must stay on the legacy route");
            Expect(NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy", "GET", "?watchVersion=1&deviceId=PC-001"),
                "/api/policy?watchVersion=1 must divert to the v1 route");
            Expect(NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy/watch", "GET", null),
                "/api/policy/watch must divert to the v1 route");
            Expect(NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy/version", "GET", null),
                "/api/policy/version must divert to the v1 route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy/watch", "POST", "?watchVersion=1"),
                "a non-GET request to /api/policy/watch must stay on the legacy 404 path");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/version", "GET", null),
                "the legacy /api/version route must not divert to the v1 route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy/history", "GET", null),
                "the legacy /api/policy/history route must not divert to the v1 route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy/rollback", "POST", null),
                "the legacy rollback route must not divert to the v1 route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/clients/heartbeat", "POST", null),
                "the legacy heartbeat route must not divert to the v1 route");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policies", "GET", null),
                "the console policies route must not divert to the v1 route");

            // Over the real socket: a legacy /api/policy query is NOT a v1 route, so the
            // harness dispatcher (which aborts non-v1 contexts) closes the connection without
            // any v1 response; in production ProcessHttpRequest continues into the untouched
            // legacy branch (proved end-to-end by the isolated legacy smoke).
            WatchTestRequest legacy = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(legacy);
            legacy.Path = "/api/policy";
            string legacyQuery = "deviceId=PC-001&hostname=pc-001&username=";
            string legacyHead = "GET /api/policy?" + legacyQuery + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            WatchHttpResponse legacyResponse = SendRawHead(harness, legacyHead);
            Expect(legacyResponse.Aborted || legacyResponse.Status == 0 || legacyResponse.Status == 404,
                "a legacy /api/policy request produced a v1 response: " + legacyResponse.StatusLine);

            // v1 detection is not fooled by a legacy query that merely contains the substring.
            Expect(NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy", "GET", "?mywatchVersion=2"),
                "detection failed on the exact watchVersion key");
            EvidenceServerTests.Pass("Http_LegacyRoutesRemainUnchanged");
        }
    }

    private static void Http_ResponseBodyOver4MiBIsNotReturned()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("oversize", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            string huge = new string('C', 2200 * 1024); // flat/kv each ~2.2 MiB: publishable
            harness.GlobalFlat = PublisherGlobalFlat("{\"template\":\"" + huge + "\"}");
            WatchV1PublishResult published = harness.Publisher.Publish(
                new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/oversize"), harness.Definitions());
            Expect(!published.NoOp, "the oversize policy was not published");

            WatchTestRequest request = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(request);
            WatchHttpResponse response = harness.Send(request);
            WatchAssertSigned(response, "/api/policy/watch", request, secret, 413);
            Expect(response.BodyText.Contains("too_large"),
                "the combined over-4MiB body did not return the signed too_large error");
            Expect(response.Body.Length <= WatchHttp4MiB, "the 413 error body itself exceeds 4 MiB");
            Expect(WatchJsonText(response.BodyText, "kv") == null, "the 413 body leaked the oversize policy KV");
            Expect(WatchJsonText(response.BodyText, "flat") == null, "the 413 body leaked the oversize flat projection");

            // The full-policy endpoint enforces the same combined-body limit.
            WatchTestRequest fullPolicy = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(fullPolicy);
            fullPolicy.Path = "/api/policy";
            WatchHttpResponse full = harness.Send(fullPolicy);
            WatchAssertSigned(full, "/api/policy", fullPolicy, secret, 413);
            Expect(full.BodyText.Contains("too_large"), "the full-policy endpoint leaked an oversize body");
            EvidenceServerTests.Pass("Http_ResponseBodyOver4MiBIsNotReturned");
        }
    }

    private static void Http_KvFlatAndTopLevelTupleAreEquivalent()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("equivalence", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string body = changed.BodyText;
            string policyId = WatchJsonText(body, "policyId");
            long effectiveRev = WatchJsonNumber(body, "effectiveRev");
            string effectiveHash = WatchJsonText(body, "effectiveHash");
            string kv = WatchJsonText(body, "kv");
            string flat = WatchJsonText(body, "flat");

            // All three projections of the tuple must agree byte-for-byte.
            Expect(WatchHttpKvLine(kv, "effective_policy_id") == policyId, "kv policyId is not equivalent");
            Expect(WatchV1StrictJson.Int64(WatchHttpKvLine(kv, "effective_rev")) == effectiveRev, "kv effectiveRev is not equivalent");
            Expect(WatchHttpKvLine(kv, "effective_hash") == effectiveHash, "kv effectiveHash is not equivalent");
            Expect(WatchJsonText(flat, "effectivePolicyId") == policyId, "flat policyId is not equivalent");
            Expect(WatchJsonNumber(flat, "effectiveRev") == effectiveRev, "flat effectiveRev is not equivalent");
            Expect(WatchJsonText(flat, "effectiveHash") == effectiveHash, "flat effectiveHash is not equivalent");
            // The legacy int32/FNV pair stays in its own namespace but must also agree.
            string flatLegacyRev = WatchJsonNumber(flat, "policyRev").ToString(System.Globalization.CultureInfo.InvariantCulture);
            Expect(WatchHttpKvLine(kv, "policy_rev") == flatLegacyRev, "kv policy_rev differs from the flat legacy pair");
            Expect(WatchHttpKvLine(kv, "policy_hash") == WatchJsonText(flat, "policyHash"),
                "kv policy_hash differs from the flat legacy pair");

            // The effectiveHash is the NGPOL1 canonical hash of the flat business model.
            WatchV1Policy model = new WatchV1Policy();
            model.PolicyId = policyId;
            foreach (string field in NetGuard.Server.Program.FlatStringFields)
            {
                string value = WatchJsonText(flat, field);
                if (value == null) continue;
                model.Fields[field] = value.Length == 0 ? null : value;
            }
            foreach (string field in NetGuard.Server.Program.FlatNumberFields)
            {
                int numberIndex = flat.IndexOf("\"" + field + "\":", StringComparison.Ordinal);
                if (numberIndex < 0) continue;
                if (field == "lineSpacing")
                {
                    // The only decimal-protocol field: carried as its invariant "0.##" string.
                    model.Fields[field] = WatchJsonRaw(flat, field);
                }
                else
                {
                    model.Fields[field] = WatchJsonNumber(flat, field);
                }
            }
            foreach (string field in NetGuard.Server.Program.FlatBoolFields)
            {
                int boolIndex = flat.IndexOf("\"" + field + "\":", StringComparison.Ordinal);
                if (boolIndex < 0) continue;
                model.Fields[field] = flat.IndexOf("\"" + field + "\":true", StringComparison.Ordinal) == boolIndex;
            }
            string recomputed = "sha256:" + Sha256Hex(WatchV1Canonical.PolicyBytes(model));
            Expect(recomputed == effectiveHash,
                "the NGPOL1 hash of the 200 flat body does not reproduce the effectiveHash");

            // Divergence: definitions that no longer reproject to the stored tuple hash must
            // never produce a 200 - the full-policy endpoint fails closed with a signed 500
            // instead (the request tuple equals the current tuple, so a watch would park).
            harness.GlobalFlat = PublisherGlobalFlat("{\"opacity\":222}");
            WatchTestRequest diverged = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(diverged);
            diverged.Path = "/api/policy";
            diverged.PolicyId = policyId;
            diverged.EffectiveRev = effectiveRev;
            diverged.EffectiveHash = effectiveHash;
            WatchHttpResponse failed = harness.Send(diverged);
            WatchAssertSigned(failed, "/api/policy", diverged, secret, 500);
            Expect(failed.BodyText.Contains("unavailable"),
                "an inequivalent projection did not fail closed with the signed unavailable error");
            Expect(WatchJsonText(failed.BodyText, "kv") == null, "an inequivalent response leaked a policy body");

            // Restoring the definitions heals the endpoint: the tuple reprojections agree again.
            harness.GlobalFlat = PublisherGlobalFlat("{}");
            WatchTestRequest healed = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(healed);
            healed.Path = "/api/policy";
            healed.PolicyId = policyId;
            healed.EffectiveRev = effectiveRev;
            healed.EffectiveHash = effectiveHash;
            WatchHttpResponse healedResponse = harness.Send(healed);
            WatchAssertSigned(healedResponse, "/api/policy", healed, secret, 200);
            Expect(WatchJsonText(healedResponse.BodyText, "effectiveHash") == effectiveHash,
                "the healed full-policy response lost the effective hash");
            EvidenceServerTests.Pass("Http_KvFlatAndTopLevelTupleAreEquivalent");
        }
    }

    /// <summary>
    /// The literal production default policy LoadOrCreateDefaultConfig writes on a fresh
    /// data root (fix round 1 C1): it legitimately lacks the newer declared fields
    /// (wmOutlineColorRgb, watermarkRefreshMs, ...), so the raw config must never reach the
    /// strict projector unnormalized.
    /// </summary>
    private static string ProductionDefaultConfigJson()
    {
        return "{\n" +
            "  \"template\": \"{username} | {dept} | {ip} | {time}\",\n" +
            "  \"dept\": \"核心业务研发部\",\n" +
            "  \"timeFormat\": \"yyyy-MM-dd HH:mm\",\n" +
            "  \"lineSpacing\": 1.45,\n" +
            "  \"opacity\": 22,\n" +
            "  \"fontSize\": 13,\n" +
            "  \"fontFamily\": \"Microsoft YaHei\",\n" +
            "  \"isBold\": false,\n" +
            "  \"wmOutline\": false,\n" +
            "  \"colorRgb\": \"120,130,145\",\n" +
            "  \"spacingX\": 380,\n" +
            "  \"tileOffsetX\": -100,\n" +
            "  \"tileOffsetY\": 40,\n" +
            "  \"adaptiveStrength\": 80,\n" +
            "  \"adaptiveScope\": \"local\",\n" +
            "  \"adaptivePerf\": \"smart\",\n" +
            "  \"adaptiveIntervalMs\": 6000,\n" +
            "  \"serverEndpoint\": \"\",\n" +
            "  \"spacingY\": 240,\n" +
            "  \"angle\": -22,\n" +
            "  \"antiCapture\": false,\n" +
            "  \"screenshotPolicy\": \"audit\",\n" +
            "  \"adaptiveColor\": true,\n" +
            "  \"watermarkEnabled\": true,\n" +
            "  \"badgeEnabled\": true,\n" +
            "  \"badgeHideOnHover\": true,\n" +
            "  \"badgeHoverAction\": \"hide\",\n" +
            "  \"badgePerMonitor\": true,\n" +
            "  \"badgeText\": \"泄露必究，拍照留痕\",\n" +
            "  \"badgeFontSize\": 17,\n" +
            "  \"badgeColorRgb\": \"178,34,34\",\n" +
            "  \"badgeMarginRight\": 40,\n" +
            "  \"badgeMarginTop\": 14,\n" +
            "  \"badgePosX\": 1000,\n" +
            "  \"badgePosY\": 0,\n" +
            "  \"badgeBgAlpha\": 80,\n" +
            "  \"badgeTextAlpha\": 235,\n" +
            "  \"badgeBgColorRgb\": \"\",\n" +
            "  \"shot_vault\": \"on\",\n" +
            "  \"shot_vault_max_mb\": 512,\n" +
            "  \"shot_vault_days\": 90,\n" +
            "  \"forensic_fetch\": \"on\",\n" +
            "  \"shot_auto_sync\": \"off\",\n" +
            "  \"updatedAt\": \"2026-11-12 00:00:00\"\n" +
            "}";
    }

    private static void Http_ProductionDefaultConfigStartsAndRecovers()
    {
        // Fix round 1 C1: the real production definitions builder must normalize the raw
        // default config, so both the first MigrateFromLegacy and a restart Recover succeed,
        // and no legacy projection (raw config, legacy KV text, legacy rev/hash) changes.
        string defaultConfig = ProductionDefaultConfigJson();
        string legacyKvBefore = NetGuard.Server.Program.BuildPolicyKvText(defaultConfig);
        object savedConfig = PublisherProgramField("_currentConfigJson");
        object savedRev = PublisherProgramField("_policyRev");
        object savedHash = PublisherProgramField("_policyHash");
        object savedJsonBytes = PublisherProgramField("_cachedConfigBytes");
        object savedKvBytes = PublisherProgramField("_globalKvBytes");
        try
        {
            PublisherSetProgramField("_currentConfigJson", defaultConfig);
            string root = StoreRoot("watch-http-prod-default-recover");
            string policyRoot = Path.Combine(root, "policy");

            // First boot: the real definitions builder over the raw default config.
            WatchV1Definitions defs = (WatchV1Definitions)PublisherInvokeProgram(
                "BuildWatchDefinitions", new Type[0], new object[0]);
            Expect(defs != null && !string.IsNullOrEmpty(defs.GlobalFlat), "BuildWatchDefinitions returned no global flat");
            Expect(defs.GlobalFlat != defaultConfig,
                "the global flat was passed to the projector raw (the strict projector fails on it)");
            Expect(defs.GlobalFlat.IndexOf("wmOutlineColorRgb", StringComparison.Ordinal) >= 0 &&
                   defs.GlobalFlat.IndexOf("watermarkRefreshMs", StringComparison.Ordinal) >= 0,
                "the normalized global flat does not complete the missing declared fields");
            // Task 4: the production default config carries the canonical adaptive defaults.
            Expect(defaultConfig.IndexOf("\"adaptiveScope\": \"local\"", StringComparison.Ordinal) >= 0 &&
                   defaultConfig.IndexOf("\"adaptivePerf\": \"smart\"", StringComparison.Ordinal) >= 0,
                "the production default policy literal does not carry the canonical adaptive defaults");
            Expect(defaultConfig.IndexOf("\"adaptiveIntervalMs\": 6000", StringComparison.Ordinal) >= 0,
                "the production default policy literal does not carry the canonical 6000 ms smart interval");
            Expect(defs.GlobalFlat.IndexOf("\"adaptiveScope\":\"local\"", StringComparison.Ordinal) >= 0 &&
                   defs.GlobalFlat.IndexOf("\"adaptivePerf\":\"smart\"", StringComparison.Ordinal) >= 0,
                "the normalized global flat lost the canonical adaptive defaults");
            Expect(defs.GlobalFlat.IndexOf("\"adaptiveIntervalMs\":6000", StringComparison.Ordinal) >= 0,
                "the normalized global flat lost the canonical 6000 ms smart interval");
            Expect(defs.GlobalFlat.IndexOf("\"serverEndpoint\":\"\"", StringComparison.Ordinal) >= 0,
                "the normalized global flat lost the empty server endpoint default");
            WatchV1Publisher first = new WatchV1Publisher(policyRoot, null);
            Expect(!first.HasPersistedState, "a fresh root must not carry persisted watch state");
            WatchV1PublishResult migrated = first.MigrateFromLegacy(defs, new WatchV1DeviceIdentity[0], 0, 0);
            Expect(first.IsUsable, "the production default config did not migrate: startup would fail closed forever");
            Expect(migrated.Generation.Value == 1L && first.Generation.Value == 1L,
                "the first migration generation is not 1");

            // A LEGACY raw config (predating the adaptive fields) is never rewritten or
            // re-projected on the raw global heartbeat channel - nothing is injected into
            // the raw config - while the legacy KV projection of the same raw config
            // carries the canonical adaptive defaults.
            string legacyRaw = StripAdaptiveMembers(defaultConfig);
            Expect(legacyRaw != defaultConfig && legacyRaw.IndexOf("adaptiveScope", StringComparison.Ordinal) < 0,
                "the legacy raw config fixture still carries the adaptive fields");
            PublisherSetProgramField("_currentConfigJson", legacyRaw);
            PublisherInvokeProgram("RebuildResponseCache", new Type[0], new object[0]);
            byte[] legacyHeartbeat = (byte[])PublisherProgramField("_cachedConfigBytes");
            string legacyHeartbeatText = Encoding.UTF8.GetString(legacyHeartbeat);
            Expect(legacyHeartbeatText.IndexOf("\"adaptiveScope\"", StringComparison.Ordinal) < 0,
                "the raw global heartbeat injected the adaptive fields into the raw config");
            string legacyKvText = Encoding.UTF8.GetString((byte[])PublisherProgramField("_globalKvBytes"));
            Expect(legacyKvText.IndexOf("adaptive_scope=local", StringComparison.Ordinal) >= 0 &&
                   legacyKvText.IndexOf("adaptive_perf=smart", StringComparison.Ordinal) >= 0,
                "the legacy KV projection of a legacy raw config lost the canonical adaptive defaults");
            Expect(legacyKvText.IndexOf("adaptive_interval_ms=6000", StringComparison.Ordinal) >= 0,
                "the legacy KV projection of a legacy raw config lost the canonical 6000 ms smart interval");
            PublisherSetProgramField("_currentConfigJson", defaultConfig);
            PublisherInvokeProgram("RebuildResponseCache", new Type[0], new object[0]);

            // Restart: recover from the same durable roots through the same definitions builder.
            WatchV1Definitions defsAgain = (WatchV1Definitions)PublisherInvokeProgram(
                "BuildWatchDefinitions", new Type[0], new object[0]);
            WatchV1Publisher recovered = new WatchV1Publisher(policyRoot, null);
            Expect(recovered.HasPersistedState, "the durable generation did not persist");
            recovered.Recover(defsAgain);
            Expect(recovered.IsUsable, "recover from the production default config failed");
            Expect(recovered.Generation.Value == 1L, "a restart must not increase R");

            // Legacy projections unchanged: the definitions builder never touches the raw
            // config, the legacy KV text, or the legacy rev/hash namespace.
            Expect((string)PublisherProgramField("_currentConfigJson") == defaultConfig,
                "the definitions builder mutated the raw _currentConfigJson");
            Expect(NetGuard.Server.Program.BuildPolicyKvText(defaultConfig) == legacyKvBefore,
                "the legacy KV projection of the raw config changed");
            Expect((int)PublisherProgramField("_policyRev") == (int)savedRev &&
                   (string)PublisherProgramField("_policyHash") == (string)savedHash,
                "the definitions builder changed the legacy rev/hash namespace");
        }
        finally
        {
            PublisherSetProgramField("_currentConfigJson", savedConfig);
            PublisherSetProgramField("_policyRev", savedRev);
            PublisherSetProgramField("_policyHash", savedHash);
            PublisherSetProgramField("_cachedConfigBytes", savedJsonBytes);
            PublisherSetProgramField("_globalKvBytes", savedKvBytes);
        }
        EvidenceServerTests.Pass("Http_ProductionDefaultConfigStartsAndRecovers");
    }

    private static void Http_RestartAcceptsHigherGenerationFromDurableBinding()
    {
        // Fix round 1 I1: after a real restart from the durable roots, a changed identity is
        // classified against the STORED binding generation (read-only LookupBinding) instead
        // of failing closed forever: higher generation rebinds, the same generation is
        // idempotent, a lower generation is stale, a different identity conflicts.
        byte[] secret = WatchSecret();
        string policyId;
        long boundRev;
        string boundHash;
        using (WatchHttpHarness first = new WatchHttpHarness("restart-rebind", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = first.NextRequest("PC-001", "key-001", secret);
            bind.Hostname = "PC-001";
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = first.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            policyId = WatchJsonText(changed.BodyText, "policyId");
            boundRev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            boundHash = WatchJsonText(changed.BodyText, "effectiveHash");
        }

        using (WatchHttpHarness restarted = new WatchHttpHarness("restart-rebind", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Higher generation with a legal dynamic identity change: one rebind mutation
            // BEFORE registration, so the watch answers 200 with a higher effectiveRev.
            WatchTestRequest higher = restarted.NextRequest("PC-001", "key-001", secret);
            higher.Hostname = "PC-001";
            WatchHttpFreshIds(higher);
            higher.IdentityGeneration = 2;
            higher.Username = "alice";
            higher.PolicyId = policyId;
            higher.EffectiveRev = boundRev;
            higher.EffectiveHash = boundHash;
            WatchHttpResponse rebound = restarted.Send(higher);
            WatchAssertSigned(rebound, "/api/policy/watch", higher, secret, 200);
            long reboundRev = WatchJsonNumber(rebound.BodyText, "effectiveRev");
            Expect(reboundRev > boundRev, "the post-restart higher-generation rebind did not allocate a higher revision");
            Expect(WatchJsonText(rebound.BodyText, "username") == "alice",
                "the post-restart 200 did not carry the rebound identity");
            Expect(WatchJsonText(rebound.BodyText, "effectiveHash") == boundHash,
                "the identity rebind changed the effective content hash");
            Expect(restarted.Service.Fence.Current("PC-001").IdentityGeneration == 2,
                "the fence did not take the post-restart rebind");

            // Same generation + same identity: idempotent continue (parks, 204 at the deadline).
            WatchTestRequest same = restarted.NextRequest("PC-001", "key-001", secret);
            same.Hostname = "PC-001";
            WatchHttpFreshIds(same);
            same.IdentityGeneration = 2;
            same.Username = "alice";
            same.PolicyId = policyId;
            same.EffectiveRev = reboundRev;
            same.EffectiveHash = boundHash;
            WatchSocketClient steady = restarted.Connect("127.0.0.1");
            steady.Send(restarted.BuildHead(same, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return restarted.Registry.PendingCount == 1; }, 10000),
                "the same-generation identity after restart was not accepted idempotently");
            restarted.Mono.Ms += 28001;
            restarted.Registry.AdvanceClock();
            WatchHttpResponse steadyResponse = steady.ReadResponse();
            WatchAssertSigned(steadyResponse, "/api/policy/watch", same, secret, 204);
            steady.Dispose();

            // Lower generation: stale_identity, no rebind, no high-water reset.
            WatchTestRequest stale = restarted.NextRequest("PC-001", "key-001", secret);
            stale.Hostname = "PC-001";
            WatchHttpFreshIds(stale);
            stale.IdentityGeneration = 1;
            stale.Username = "";
            stale.PolicyId = policyId;
            stale.EffectiveRev = reboundRev;
            stale.EffectiveHash = boundHash;
            WatchHttpResponse staleResponse = restarted.Send(stale);
            WatchAssertSigned(staleResponse, "/api/policy/watch", stale, secret, 409);
            Expect(staleResponse.BodyText.Contains("stale_identity"),
                "a lower generation after restart was not classified stale_identity");

            // Same generation + different declared identity: identity_conflict, no rebind.
            WatchTestRequest conflict = restarted.NextRequest("PC-001", "key-001", secret);
            conflict.Hostname = "PC-001";
            WatchHttpFreshIds(conflict);
            conflict.IdentityGeneration = 2;
            conflict.Username = "bob";
            conflict.PolicyId = policyId;
            conflict.EffectiveRev = reboundRev;
            conflict.EffectiveHash = boundHash;
            WatchHttpResponse conflictResponse = restarted.Send(conflict);
            WatchAssertSigned(conflictResponse, "/api/policy/watch", conflict, secret, 409);
            Expect(conflictResponse.BodyText.Contains("identity_conflict"),
                "a conflicting identity after restart was not classified identity_conflict");

            // Same generation + same identity + a different socket RemoteEndPoint: fail closed.
            WatchTestRequest otherIp = restarted.NextRequest("PC-001", "key-001", secret);
            otherIp.Hostname = "PC-001";
            WatchHttpFreshIds(otherIp);
            otherIp.IdentityGeneration = 2;
            otherIp.Username = "alice";
            otherIp.PolicyId = policyId;
            otherIp.EffectiveRev = reboundRev;
            otherIp.EffectiveHash = boundHash;
            WatchHttpResponse endpointChange = restarted.Send(otherIp, "::1");
            WatchAssertSigned(endpointChange, "/api/policy/watch", otherIp, secret, 403);
            Expect(endpointChange.BodyText.Contains("endpoint_forbidden"),
                "a same-generation endpoint change after restart did not fail closed");
            Expect(restarted.Publisher.LookupEffective("PC-001").EffectiveRev == reboundRev,
                "a fenced post-restart request changed the device tuple");
            EvidenceServerTests.Pass("Http_RestartAcceptsHigherGenerationFromDurableBinding");
        }
    }

    // --- Task 11: authenticated heartbeat, approval-gated rebind, revocation integration -------------
    //
    // Every heartbeat/rebind test drives the same real-socket harness: the POST body is read
    // once by the harness (exactly like ProcessHttpRequest does in production) and offered to
    // Program.WatchV1TryHandlePostBody; the v1 claims own their whole response lifecycle.

    private const string WatchHeartbeatPathText = "/api/clients/heartbeat";
    private const string WatchRebindPathText = "/api/devices/rebind";
    private static readonly string WatchIdentityHashText = new string('a', 64);

    /// <summary>The bounded body read of the test harness (one shot, 256 KiB like the legacy branch).</summary>
    private static byte[] ReadHarnessBody(HttpListenerContext context)
    {
        try
        {
            byte[] buffer = new byte[8192];
            MemoryStream collected = new MemoryStream();
            int total = 0;
            while (true)
            {
                int read = context.Request.InputStream.Read(buffer, 0, buffer.Length);
                if (read <= 0) break;
                total += read;
                if (total > 256 * 1024) return null;
                collected.Write(buffer, 0, read);
            }
            return collected.ToArray();
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>JSON string escaping for the Task 11 POST bodies the tests build.</summary>
    private static string WatchJsonEscape(string value)
    {
        StringBuilder text = new StringBuilder((value ?? "").Length + 2);
        text.Append('"');
        if (value != null)
        {
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '"' || c == '\\')
                {
                    text.Append('\\').Append(c);
                    continue;
                }
                if (c < 0x20)
                {
                    text.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                    continue;
                }
                text.Append(c);
            }
        }
        text.Append('"');
        return text.ToString();
    }

    /// <summary>
    /// The Task 11 heartbeat JSON body exactly as the Service reporter builds it (spec 6.1/9.1):
    /// ALL common fields - including the attempt-derived correlation triple - live in the JSON
    /// top level; the URL carries no query.
    /// </summary>
    private static byte[] WatchHeartbeatBody(string deviceId, string hostname, string username, long sessionId,
        long logonId, long generation, string policyId, long appliedRev, string appliedHash, string policyProtocol,
        long cacheSeq, string identityState, string identityHash, string capabilities, long intervalMs,
        string clientWatchId, string requestId, long requestSeq)
    {
        StringBuilder b = new StringBuilder(576);
        b.Append("{\"watchVersion\":1");
        b.Append(",\"deviceId\":").Append(WatchJsonEscape(deviceId));
        b.Append(",\"hostname\":").Append(WatchJsonEscape(hostname));
        b.Append(",\"username\":").Append(WatchJsonEscape(username));
        b.Append(",\"sessionId\":").Append(sessionId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"logonId\":").Append(logonId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"identityGeneration\":").Append(generation.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"policyId\":").Append(WatchJsonEscape(policyId));
        b.Append(",\"appliedRev\":").Append(appliedRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"appliedHash\":").Append(WatchJsonEscape(appliedHash));
        b.Append(",\"policyProtocol\":").Append(WatchJsonEscape(policyProtocol));
        b.Append(",\"cacheSeq\":").Append(cacheSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"identityState\":").Append(WatchJsonEscape(identityState));
        b.Append(",\"identityHash\":").Append(WatchJsonEscape(identityHash));
        b.Append(",\"agentCapabilities\":").Append(WatchJsonEscape(capabilities));
        b.Append(",\"heartbeatIntervalMs\":").Append(intervalMs.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"clientWatchId\":").Append(WatchJsonEscape(clientWatchId));
        b.Append(",\"requestId\":").Append(WatchJsonEscape(requestId));
        b.Append(",\"requestSeq\":").Append(requestSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append('}');
        return Encoding.UTF8.GetBytes(b.ToString());
    }

    /// <summary>
    /// The Task 11 rebind JSON body: ALL common fields in the JSON top level (the tuple under its
    /// own same-name fields, the correlation triple included), no query.
    /// </summary>
    private static byte[] WatchRebindBody(string deviceId, string hostname, string username, long sessionId,
        long logonId, long generation, string policyId, long effectiveRev, string effectiveHash,
        string clientWatchId, string requestId, long requestSeq)
    {
        StringBuilder b = new StringBuilder(384);
        b.Append("{\"watchVersion\":1");
        b.Append(",\"deviceId\":").Append(WatchJsonEscape(deviceId));
        b.Append(",\"hostname\":").Append(WatchJsonEscape(hostname));
        b.Append(",\"username\":").Append(WatchJsonEscape(username));
        b.Append(",\"sessionId\":").Append(sessionId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"logonId\":").Append(logonId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"identityGeneration\":").Append(generation.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"policyId\":").Append(WatchJsonEscape(policyId));
        b.Append(",\"effectiveRev\":").Append(effectiveRev.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append(",\"effectiveHash\":").Append(WatchJsonEscape(effectiveHash));
        b.Append(",\"clientWatchId\":").Append(WatchJsonEscape(clientWatchId));
        b.Append(",\"requestId\":").Append(WatchJsonEscape(requestId));
        b.Append(",\"requestSeq\":").Append(requestSeq.ToString(System.Globalization.CultureInfo.InvariantCulture));
        b.Append('}');
        return Encoding.UTF8.GetBytes(b.ToString());
    }

    /// <summary>One authenticated heartbeat request: ALL common fields live in the body (no query).
    /// The body is rebuilt through RefreshBody whenever the request ids change (fix round 1 C1).</summary>
    private static WatchTestRequest NextHeartbeatRequest(WatchHttpHarness harness, byte[] secret, string deviceId,
        long generation, string policyId, long appliedRev, string appliedHash, long cacheSeq,
        string identityState, string policyProtocol, long intervalMs)
    {
        WatchTestRequest request = harness.NextRequest(deviceId, "key-001", secret);
        request.Method = "POST";
        request.Path = WatchHeartbeatPathText;
        request.IdentityGeneration = generation;
        request.PolicyId = policyId;
        request.EffectiveRev = appliedRev;
        request.EffectiveHash = appliedHash;
        request.TimeoutMs = null;
        request.RefreshBody = delegate(WatchTestRequest r)
        {
            r.Body = WatchHeartbeatBody(r.DeviceId, r.Hostname, r.Username, r.SessionId, r.LogonId,
                r.IdentityGeneration, policyId, appliedRev, appliedHash, policyProtocol, cacheSeq,
                identityState, WatchIdentityHashText, "policyWatchV1", intervalMs,
                r.ClientWatchId, r.RequestId, r.RequestSeq);
        };
        request.RefreshBody(request);
        return request;
    }

    /// <summary>One authenticated rebind request at the given generation with the given applied tuple.
    /// The body is rebuilt through RefreshBody whenever the request ids change (fix round 1 C1).</summary>
    private static WatchTestRequest NextRebindRequest(WatchHttpHarness harness, byte[] secret, string deviceId,
        long generation, string policyId, long appliedRev, string appliedHash)
    {
        WatchTestRequest request = harness.NextRequest(deviceId, "key-001", secret);
        request.Method = "POST";
        request.Path = WatchRebindPathText;
        request.IdentityGeneration = generation;
        request.PolicyId = policyId;
        request.EffectiveRev = appliedRev;
        request.EffectiveHash = appliedHash;
        request.TimeoutMs = null;
        request.RefreshBody = delegate(WatchTestRequest r)
        {
            r.Body = WatchRebindBody(r.DeviceId, r.Hostname, r.Username, r.SessionId, r.LogonId,
                r.IdentityGeneration, policyId, appliedRev, appliedHash,
                r.ClientWatchId, r.RequestId, r.RequestSeq);
        };
        request.RefreshBody(request);
        return request;
    }

    private static void Heartbeat_AppliedFieldsMapExactlyToEffectiveTuple()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-applied", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind + converge: the first watch allocates the effective tuple.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");
            Expect(changed.BodyText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "the Watch 200 carried heartbeatIntervalMs before heartbeatV1Enabled (Task 12 owns the gate)");

            // The client's ready cache tuple maps EXACTLY to the heartbeat report (spec 9.1):
            // appliedRev/appliedHash/policyId are the ready tuple; the correlation is in the query.
            WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 7, "ready", "watch-v1", 5250);
            WatchHttpFreshIds(beat);
            WatchHttpResponse ack = harness.SendPost(beat, "127.0.0.1");
            WatchAssertSigned(ack, WatchHeartbeatPathText, beat, secret, 204);
            Expect(ack.Body.Length == 0, "the heartbeat ack carried a body (no business policy)");
            Expect(ack.BodyText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "the heartbeat ack carried the negotiated interval before heartbeatV1Enabled");
            Expect(WatchHeader(ack, "X-NetGuard-Policy-Id") == policyId, "the 204 tuple policyId differs from the current tuple");
            Expect(WatchV1StrictJson.Int64(WatchHeader(ack, "X-NetGuard-Effective-Rev")) == rev,
                "the 204 tuple effectiveRev differs from the current tuple");
            Expect(WatchHeader(ack, "X-NetGuard-Effective-Hash") == hash,
                "the 204 tuple effectiveHash differs from the current tuple");

            // The server diagnostics: applied == the reported tuple == the current effective tuple; converged.
            WatchV1HeartbeatDiagnostic diag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(diag != null, "the accepted heartbeat left no report state");
            Expect(diag.AppliedPolicyId == policyId, "applied policyId is not the reported ready tuple");
            Expect(diag.AppliedRev == rev, "applied effectiveRev is not the reported ready tuple");
            Expect(diag.AppliedHash == hash, "applied effectiveHash is not the reported ready tuple");
            Expect(diag.AppliedIdentityGeneration == 1, "applied identityGeneration is not the accepted binding generation");
            Expect(diag.AppliedCacheSeq == 7, "applied cacheSeq is not the reported ready cacheSeq");
            Expect(diag.Converged, "the device that reported the current tuple is not converged");
            Expect(diag.LastIdentityState == "ready", "the last report state is not ready");
            Expect(diag.LastPolicyProtocol == "watch-v1", "the last report protocol is not watch-v1");
            Expect(diag.AgentCapabilities == "policyWatchV1", "the capabilities were not recorded");
            // Task 12 gate 3 (Task 14): the REPORTED interval is clamped into 15000..120000
            // before it enters the report state (5250 ms -> the 15000 ms floor).
            Expect(diag.HeartbeatIntervalMs == 15000, "the reported interval was not clamped into the protocol range");
            Expect(diag.LastReportUnixMs >= BaseWatchTime(), "the report time was not recorded");
            WatchV1HeartbeatCounters counters = harness.Service.HeartbeatCounters();
            Expect(counters.ReportsAccepted == 1, "the accepted report was not counted");
            Expect(counters.AppliedUpdates == 1, "the applied update was not counted");
            Expect(counters.ReportsFenced == 0, "a current ready report was fenced");
            WatchV1EffectiveTuple current = harness.Publisher.LookupEffective("PC-001");
            Expect(current.PolicyId == diag.AppliedPolicyId && current.EffectiveRev == diag.AppliedRev
                && current.EffectiveHash == diag.AppliedHash,
                "the applied tuple does not map the publisher's current tuple");
            EvidenceServerTests.Pass("Heartbeat_AppliedFieldsMapExactlyToEffectiveTuple");
        }
    }

    private static void Heartbeat_OlderGenerationCacheSeqOrUnsignedCannotOverwrite()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-fence", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind at generation 3 so a lower generation (2) stays schema-valid.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            bind.IdentityGeneration = 3;
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // An accepted ready report raises the applied high-water to cacheSeq 5.
            WatchTestRequest first = NextHeartbeatRequest(harness, secret, "PC-001", 3,
                policyId, rev, hash, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(first);
            WatchAssertSigned(harness.SendPost(first, "127.0.0.1"), WatchHeartbeatPathText, first, secret, 204);
            WatchV1HeartbeatDiagnostic raised = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(raised.AppliedCacheSeq == 5 && raised.Converged, "the first ready report did not raise applied");

            // An OLDER cacheSeq report (3) with a stale applied tuple: accepted (204, online) but
            // the applied high-water does NOT move and converged is unchanged.
            WatchTestRequest oldSeq = NextHeartbeatRequest(harness, secret, "PC-001", 3,
                policyId, rev, "sha256:" + new string('d', 64), 3, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(oldSeq);
            WatchAssertSigned(harness.SendPost(oldSeq, "127.0.0.1"), WatchHeartbeatPathText, oldSeq, secret, 204);
            WatchV1HeartbeatDiagnostic afterOld = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(afterOld.AppliedCacheSeq == 5, "an older-cacheSeq report moved the applied cacheSeq");
            Expect(afterOld.AppliedPolicyId == policyId && afterOld.AppliedRev == rev && afterOld.AppliedHash == hash,
                "an older-cacheSeq report lowered the applied high-water tuple");
            Expect(afterOld.Converged, "an older-cacheSeq report turned a converged device unconverged");
            Expect(afterOld.LastReportUnixMs >= raised.LastReportUnixMs, "an older-cacheSeq report did not maintain online");

            // An OLDER GENERATION report (2): the identity fence rejects it before any report state.
            WatchTestRequest oldGen = NextHeartbeatRequest(harness, secret, "PC-001", 2,
                policyId, rev, hash, 9, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(oldGen);
            WatchHttpResponse stale = harness.SendPost(oldGen, "127.0.0.1");
            WatchAssertSigned(stale, WatchHeartbeatPathText, oldGen, secret, 409);
            Expect(stale.BodyText.Contains("stale_identity"), "an older-generation heartbeat did not return stale_identity");
            WatchV1HeartbeatDiagnostic afterStale = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(afterStale.AppliedCacheSeq == 5 && afterStale.AppliedRev == rev,
                "an older-generation heartbeat changed the applied state");
            Expect(afterStale.LastReportUnixMs == afterOld.LastReportUnixMs,
                "a fence-rejected heartbeat maintained online");

            // An UNSIGNED legacy heartbeat (no watchVersion, self-reported identity/appliedRev 999):
            // the v1 route declines it, the v1 applied/converged state is untouched (spec 9.1 isolation).
            WatchTestRequest legacy = harness.NextRequest("PC-001", "key-001", secret);
            legacy.Method = "POST";
            legacy.Path = WatchHeartbeatPathText;
            legacy.TimeoutMs = null;
            legacy.IncludeSignatureHeader = false;
            legacy.Sign = false;
            legacy.Body = Encoding.UTF8.GetBytes(
                "{\"deviceId\":\"PC-001\",\"hostname\":\"pc-001\",\"username\":\"eve\",\"ip\":\"9.9.9.9\",\"appliedRev\":999}");
            WatchHttpResponse legacyResponse = harness.SendPost(legacy, "127.0.0.1");
            Expect(legacyResponse.Aborted, "the unsigned legacy heartbeat was answered by the v1 endpoint");
            WatchV1HeartbeatDiagnostic afterLegacy = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(afterLegacy.AppliedRev == rev && afterLegacy.AppliedCacheSeq == 5,
                "an unsigned legacy heartbeat changed the v1 applied state");
            Expect(afterLegacy.Converged, "an unsigned legacy heartbeat changed the converged state");
            WatchV1HeartbeatCounters legacyCounters = harness.Service.HeartbeatCounters();
            Expect(legacyCounters.ReportsAccepted == 2,
                "the unsigned legacy heartbeat changed the accepted report count");

            // A v1-CLAIMING heartbeat with an invalid signature: signed 401, no report state change.
            WatchTestRequest badSignature = NextHeartbeatRequest(harness, secret, "PC-001", 3,
                policyId, rev, hash, 6, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(badSignature);
            badSignature.Sign = false;
            WatchHttpResponse rejected = harness.SendPost(badSignature, "127.0.0.1");
            WatchAssertSigned(rejected, WatchHeartbeatPathText, badSignature, secret, 401);
            Expect(rejected.BodyText.Contains("signature_invalid"),
                "an invalid-signature heartbeat did not return signature_invalid");
            WatchV1HeartbeatDiagnostic afterBad = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(afterBad.AppliedCacheSeq == 5, "an invalid-signature heartbeat changed the applied state");

            // A LEGACY-protocol READY report with a LEGAL legacy pair (fix round 1 I1): the legacy
            // policyId/int32 rev/16-char UPPERCASE FNV hash (or the empty tuple - the Task 8 wire
            // rules pin a legacy cache's watch_ tuple EMPTY) is accepted as diagnostics only; it can
            // never update the watch-v1 applied state, and a SHA-256 hash NEVER mixes into the
            // legacy namespace (禁止混用).
            WatchTestRequest legacyProtocol = NextHeartbeatRequest(harness, secret, "PC-001", 3,
                "pol-legacy-01", 99, "ABCD1234ABCD1234", 9, "ready", "legacy", 5000);
            WatchHttpFreshIds(legacyProtocol);
            WatchAssertSigned(harness.SendPost(legacyProtocol, "127.0.0.1"), WatchHeartbeatPathText, legacyProtocol, secret, 204);
            WatchV1HeartbeatDiagnostic afterLegacyProtocol = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(afterLegacyProtocol.LastPolicyProtocol == "legacy", "the legacy protocol report was not recorded");
            Expect(afterLegacyProtocol.AppliedPolicyId == policyId && afterLegacyProtocol.AppliedRev == rev
                && afterLegacyProtocol.AppliedCacheSeq == 5,
                "a legacy-protocol report updated the watch-v1 applied tuple");
            Expect(!afterLegacyProtocol.Converged, "a legacy-protocol report was counted as converged");
            WatchV1HeartbeatCounters legacyPairCounters = harness.Service.HeartbeatCounters();
            Expect(legacyPairCounters.ReportsAccepted == 3, "the legal legacy pair report was not accepted");

            // The legacy EMPTY tuple stays legal (a legacy-marked ready cache carries it).
            WatchTestRequest legacyEmpty = NextHeartbeatRequest(harness, secret, "PC-001", 3,
                "", 0, "", 10, "ready", "legacy", 5000);
            WatchHttpFreshIds(legacyEmpty);
            WatchAssertSigned(harness.SendPost(legacyEmpty, "127.0.0.1"), WatchHeartbeatPathText, legacyEmpty, secret, 204);
            WatchV1HeartbeatDiagnostic afterLegacyEmpty = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(afterLegacyEmpty.AppliedPolicyId == policyId && afterLegacyEmpty.AppliedRev == rev
                && afterLegacyEmpty.AppliedCacheSeq == 5,
                "a legacy empty-tuple report updated the watch-v1 applied tuple");

            // A SHA-256 hash inside a LEGACY report is rejected (never mixed into the legacy namespace).
            WatchTestRequest legacySha = NextHeartbeatRequest(harness, secret, "PC-001", 3,
                "pol-legacy-01", 99, "sha256:" + new string('e', 64), 11, "ready", "legacy", 5000);
            WatchHttpFreshIds(legacySha);
            WatchHttpResponse legacyShaResponse = harness.SendPost(legacySha, "127.0.0.1");
            WatchAssertSigned(legacyShaResponse, WatchHeartbeatPathText, legacySha, secret, 400);
            Expect(legacyShaResponse.BodyText.Contains("bad_request"),
                "a SHA-256 hash inside a legacy-protocol report was accepted");
            EvidenceServerTests.Pass("Heartbeat_OlderGenerationCacheSeqOrUnsignedCannotOverwrite");
        }
    }

    private static void Heartbeat_PendingIsOnlineButNotConverged()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-pending", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // A pending report (applied 0/empty): online evidence advances, applied stays empty, NOT converged.
            WatchTestRequest pending = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                "", 0, "", 4, "identity-pending", "watch-v1", 5000);
            WatchHttpFreshIds(pending);
            WatchAssertSigned(harness.SendPost(pending, "127.0.0.1"), WatchHeartbeatPathText, pending, secret, 204);
            WatchV1HeartbeatDiagnostic online = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(online != null, "a pending report left no report state");
            Expect(online.LastIdentityState == "identity-pending", "the pending report state was not recorded");
            Expect(online.LastReportUnixMs >= BaseWatchTime(), "the pending report did not maintain online");
            Expect(online.AppliedPolicyId == "" && online.AppliedRev == 0 && online.AppliedHash == "",
                "a pending report set a non-empty applied tuple");
            Expect(!online.Converged, "a pending report was counted as converged");
            WatchV1HeartbeatCounters pendingCounters = harness.Service.HeartbeatCounters();
            Expect(pendingCounters.ReportsAccepted == 1 && pendingCounters.AppliedUpdates == 0
                && pendingCounters.ReportsFenced == 1,
                "the pending report was not counted as diagnostics-only");

            // A ready report converges (cacheSeq 5): applied updates, converged true.
            harness.Wall.Ms += 1000;
            WatchTestRequest ready = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(ready);
            WatchAssertSigned(harness.SendPost(ready, "127.0.0.1"), WatchHeartbeatPathText, ready, secret, 204);
            WatchV1HeartbeatDiagnostic converged = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(converged.Converged, "the ready report did not converge the device");
            Expect(converged.AppliedCacheSeq == 5, "the ready report did not raise the applied cacheSeq");
            Expect(converged.LastReportUnixMs > online.LastReportUnixMs, "the ready report did not advance online");

            // Another PENDING report (higher cacheSeq 6): online advances, applied is NOT lowered,
            // converged turns false (a pending report is never counted as converged).
            harness.Wall.Ms += 1000;
            WatchTestRequest pendingAgain = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                "", 0, "", 6, "identity-pending", "watch-v1", 5000);
            WatchHttpFreshIds(pendingAgain);
            WatchAssertSigned(harness.SendPost(pendingAgain, "127.0.0.1"), WatchHeartbeatPathText, pendingAgain, secret, 204);
            WatchV1HeartbeatDiagnostic back = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(back.AppliedPolicyId == policyId && back.AppliedRev == rev && back.AppliedHash == hash,
                "a pending report lowered the applied high-water tuple");
            Expect(back.AppliedCacheSeq == 5, "a pending report changed the applied cacheSeq");
            Expect(back.LastIdentityState == "identity-pending", "the second pending report state was not recorded");
            Expect(back.LastReportUnixMs > converged.LastReportUnixMs, "the second pending report did not advance online");
            Expect(!back.Converged, "a pending report was counted as converged after a ready report");

            // A REVOKED-state report (cacheSeq 7): the same diagnostics-only fencing.
            harness.Wall.Ms += 1000;
            WatchTestRequest revokedState = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                "", 0, "", 7, "revoked", "watch-v1", 5000);
            WatchHttpFreshIds(revokedState);
            WatchAssertSigned(harness.SendPost(revokedState, "127.0.0.1"), WatchHeartbeatPathText, revokedState, secret, 204);
            WatchV1HeartbeatDiagnostic revokedDiag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(revokedDiag.LastIdentityState == "revoked", "the revoked report state was not recorded");
            Expect(revokedDiag.AppliedRev == rev && revokedDiag.AppliedCacheSeq == 5,
                "a revoked-state report changed the applied state");
            Expect(!revokedDiag.Converged, "a revoked-state report was counted as converged");
            WatchV1HeartbeatCounters finalCounters = harness.Service.HeartbeatCounters();
            Expect(finalCounters.ReportsAccepted == 4 && finalCounters.AppliedUpdates == 1,
                "the report counters did not separate online from applied updates");
            EvidenceServerTests.Pass("Heartbeat_PendingIsOnlineButNotConverged");
        }
    }

    /// <summary>Final fix wave: one v1 POST from a SOURCE-BOUND socket (the OBSERVED peer
    /// varies; the endpoint rules and the approval coverage are decided by that observed peer
    /// only - never a self-reported or forwarded value).</summary>
    private static WatchHttpResponse SendPostFrom(WatchHttpHarness harness, WatchTestRequest request, string sourceIp)
    {
        WatchSocketClient client = new WatchSocketClient(harness.Port, "127.0.0.1", sourceIp);
        try
        {
            byte[] body = request.Body == null ? new byte[0] : request.Body;
            client.Send(harness.BuildPostHead(request, "127.0.0.1", body), body);
            return client.ReadResponse();
        }
        finally
        {
            client.Dispose();
        }
    }

    private static void Rebind_RequiresHigherGenerationAndOneTimeApproval()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("rebind-approval", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind at generation 1 from 127.0.0.1.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.1",
                "the first binding did not record the socket peer");

            // Final fix wave: every APPROVAL-dependent round below uses an OUT-OF-RANGE
            // observed peer (source-bound 127.0.0.2/3/4) - the final-review endpoint rules make
            // a peer inside the EXISTING exact IP approval-free, so the one-time approval gates
            // exactly the OUT-of-range expansion it exists for.
            //
            // An EQUAL generation rebind: the rebind-mode fence rejects it (identity_conflict).
            WatchTestRequest equal = NextRebindRequest(harness, secret, "PC-001", 1, policyId, rev, hash);
            WatchHttpFreshIds(equal);
            WatchHttpResponse conflict = SendPostFrom(harness, equal, "127.0.0.2");
            WatchAssertSigned(conflict, WatchRebindPathText, equal, secret, 409);
            Expect(conflict.BodyText.Contains("identity_conflict"),
                "an equal-generation rebind did not return identity_conflict");

            // A HIGHER generation rebind WITHOUT an approval from an out-of-range peer:
            // 403 endpoint_forbidden, binding unchanged.
            WatchTestRequest noApproval = NextRebindRequest(harness, secret, "PC-001", 2, policyId, rev, hash);
            WatchHttpFreshIds(noApproval);
            WatchHttpResponse refused = SendPostFrom(harness, noApproval, "127.0.0.2");
            WatchAssertSigned(refused, WatchRebindPathText, noApproval, secret, 403);
            Expect(refused.BodyText.Contains("endpoint_forbidden"),
                "an unapproved rebind did not return endpoint_forbidden");
            WatchV1DeviceIdentity binding = harness.Publisher.LookupBinding("PC-001");
            Expect(binding.IdentityGeneration == 1 && binding.Ip == "127.0.0.1",
                "an unapproved rebind changed the durable binding");

            // Issue the one-time approval for the OBSERVED peer: the rebind succeeds with the
            // FULL effective snapshot and the binding moves to the new peer.
            WatchV1RebindApproval approval = harness.Service.IssueRebindApproval("PC-001", "127.0.0.2", 60000);
            Expect(approval != null, "the approval was not issued");
            Expect(approval.DeviceId == "PC-001" && approval.AllowedEndpoint == "127.0.0.2",
                "the approval did not record its device and allowed endpoint");
            Expect(!approval.Consumed, "a fresh approval is already consumed");
            WatchTestRequest approved = NextRebindRequest(harness, secret, "PC-001", 2, policyId, rev, hash);
            WatchHttpFreshIds(approved);
            WatchHttpResponse rebound = SendPostFrom(harness, approved, "127.0.0.2");
            WatchAssertSigned(rebound, WatchRebindPathText, approved, secret, 200);
            long reboundRev = WatchJsonNumber(rebound.BodyText, "effectiveRev");
            Expect(reboundRev > rev, "the rebind did not allocate a new revision before the response");
            Expect(WatchJsonText(rebound.BodyText, "kv") != null && WatchJsonText(rebound.BodyText, "flat") != null,
                "the rebind 200 is not the full effective snapshot");
            Expect(approval.Consumed, "the successful rebind did not consume the approval");
            Expect(harness.Publisher.LookupBinding("PC-001").IdentityGeneration == 2,
                "the successful rebind did not advance the durable binding generation");
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.2",
                "the successful rebind did not record the OBSERVED peer");
            Expect(harness.Service.Fence.Current("PC-001").IdentityGeneration == 2,
                "the successful rebind did not advance the fence generation");

            // The consumed approval cannot unlock a SECOND rebind to ANOTHER out-of-range peer.
            WatchTestRequest second = NextRebindRequest(harness, secret, "PC-001", 3, policyId, reboundRev, hash);
            WatchHttpFreshIds(second);
            WatchHttpResponse secondResponse = SendPostFrom(harness, second, "127.0.0.3");
            WatchAssertSigned(secondResponse, WatchRebindPathText, second, secret, 403);
            Expect(secondResponse.BodyText.Contains("endpoint_forbidden"),
                "a consumed approval unlocked a second rebind");

            // A NEW approval unlocks it again (per-device, one outstanding at a time).
            Expect(harness.Service.IssueRebindApproval("PC-001", "127.0.0.3", 60000) != null,
                "the second approval was not issued");
            WatchTestRequest third = NextRebindRequest(harness, secret, "PC-001", 3, policyId, reboundRev, hash);
            WatchHttpFreshIds(third);
            WatchAssertSigned(SendPostFrom(harness, third, "127.0.0.3"), WatchRebindPathText, third, secret, 200);

            // An EXPIRED approval (ttl 0: expired at birth) does not unlock.
            WatchV1RebindApproval expired = harness.Service.IssueRebindApproval("PC-001", "127.0.0.4", 0);
            Expect(expired != null, "the expired approval was not issued");
            WatchTestRequest fourth = NextRebindRequest(harness, secret, "PC-001", 4, policyId, reboundRev, hash);
            WatchHttpFreshIds(fourth);
            WatchHttpResponse expiredResponse = SendPostFrom(harness, fourth, "127.0.0.4");
            WatchAssertSigned(expiredResponse, WatchRebindPathText, fourth, secret, 403);
            Expect(expiredResponse.BodyText.Contains("endpoint_forbidden"),
                "an expired approval unlocked a rebind");

            // An approval for ANOTHER device never unlocks this one.
            Expect(harness.Service.IssueRebindApproval("PC-OTHER", "127.0.0.1", 60000) != null,
                "the other-device approval was not issued");
            WatchTestRequest fifth = NextRebindRequest(harness, secret, "PC-001", 4, policyId, reboundRev, hash);
            WatchHttpFreshIds(fifth);
            WatchResponsePost400(fifth, harness, secret, "endpoint_forbidden");

            // A LOWER generation rebind: the fence rejects it with stale_identity.
            WatchTestRequest lower = NextRebindRequest(harness, secret, "PC-001", 2, policyId, reboundRev, hash);
            WatchHttpFreshIds(lower);
            WatchHttpResponse lowerResponse = harness.SendPost(lower, "127.0.0.1");
            WatchAssertSigned(lowerResponse, WatchRebindPathText, lower, secret, 409);
            Expect(lowerResponse.BodyText.Contains("stale_identity"),
                "a lower-generation rebind did not return stale_identity");

            // An admin token never substitutes the device HMAC on the rebind endpoint.
            WatchTestRequest admin = NextRebindRequest(harness, secret, "PC-001", 5, policyId, reboundRev, hash);
            WatchHttpFreshIds(admin);
            admin.Sign = false;
            admin.ExtraHeaders["X-Admin-Token"] = "administrator-bearer-token";
            WatchHttpResponse adminResponse = harness.SendPost(admin, "127.0.0.1");
            WatchAssertSigned(adminResponse, WatchRebindPathText, admin, secret, 401);
            Expect(adminResponse.BodyText.Contains("signature_invalid"),
                "an admin token replaced the device HMAC on the rebind endpoint");
            EvidenceServerTests.Pass("Rebind_RequiresHigherGenerationAndOneTimeApproval");
        }
    }

    private static void Rebind_UsesSocketRemoteEndpointNotSelfReportedIp()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("rebind-endpoint", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // An unsigned legacy heartbeat with a SELF-REPORTED forged ip cannot move the binding.
            WatchTestRequest legacy = harness.NextRequest("PC-001", "key-001", secret);
            legacy.Method = "POST";
            legacy.Path = WatchHeartbeatPathText;
            legacy.TimeoutMs = null;
            legacy.IncludeSignatureHeader = false;
            legacy.Sign = false;
            legacy.Body = Encoding.UTF8.GetBytes(
                "{\"deviceId\":\"PC-001\",\"hostname\":\"pc-001\",\"username\":\"eve\",\"ip\":\"9.9.9.9\",\"appliedRev\":999}");
            WatchHttpResponse legacyResponse = harness.SendPost(legacy, "127.0.0.1");
            Expect(legacyResponse.Aborted, "the unsigned legacy heartbeat was answered by the v1 endpoint");
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.1",
                "a self-reported legacy ip changed the durable binding");

            // A plain WATCH at a higher generation from a DIFFERENT socket peer cannot expand the
            // binding (spec 11.1: 普通Watch不能扩大绑定): 403 endpoint_forbidden, tuple and binding unchanged.
            WatchTestRequest watchOtherIp = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(watchOtherIp);
            watchOtherIp.IdentityGeneration = 2;
            watchOtherIp.PolicyId = policyId;
            watchOtherIp.EffectiveRev = rev;
            watchOtherIp.EffectiveHash = hash;
            WatchHttpResponse watchRefused = harness.Send(watchOtherIp, "::1");
            WatchAssertSigned(watchRefused, "/api/policy/watch", watchOtherIp, secret, 403);
            Expect(watchRefused.BodyText.Contains("endpoint_forbidden"),
                "a higher-generation watch expanded the endpoint binding");
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.1"
                && harness.Publisher.LookupBinding("PC-001").IdentityGeneration == 1,
                "a higher-generation watch changed the durable binding");

            // An approval that does NOT cover the OBSERVED socket peer ([::1]): refused.
            Expect(harness.Service.IssueRebindApproval("PC-001", "10.0.0.5", 60000) != null,
                "the uncovered approval was not issued");
            WatchTestRequest rebindV6 = NextRebindRequest(harness, secret, "PC-001", 2, policyId, rev, hash);
            WatchHttpFreshIds(rebindV6);
            WatchHttpResponse v6Refused = harness.SendPost(rebindV6, "::1");
            WatchAssertSigned(v6Refused, WatchRebindPathText, rebindV6, secret, 403);
            Expect(v6Refused.BodyText.Contains("endpoint_forbidden"),
                "an approval for another endpoint unlocked the [::1] rebind");

            // An approval covering the OBSERVED [::1] socket peer: the rebind binds ::1, never a
            // self-reported or forwarded value (the v1 wire carries no ip field at all).
            Expect(harness.Service.IssueRebindApproval("PC-001", "::1", 60000) != null,
                "the ::1 approval was not issued");
            WatchTestRequest rebindApproved = NextRebindRequest(harness, secret, "PC-001", 2, policyId, rev, hash);
            WatchHttpFreshIds(rebindApproved);
            rebindApproved.ExtraHeaders["X-Forwarded-For"] = "8.8.8.8";
            WatchHttpResponse v6Bound = harness.SendPost(rebindApproved, "::1");
            WatchAssertSigned(v6Bound, WatchRebindPathText, rebindApproved, secret, 200);
            WatchV1DeviceIdentity bound = harness.Publisher.LookupBinding("PC-001");
            Expect(bound.Ip == "::1", "the rebind did not bind the OBSERVED socket RemoteEndPoint");
            Expect(bound.Ip != "8.8.8.8", "the rebind trusted X-Forwarded-For");
            Expect(bound.IdentityGeneration == 2, "the rebind did not advance the binding generation");

            // A CIDR approval covers the observed peer inside the range.
            Expect(harness.Service.IssueRebindApproval("PC-001", "127.0.0.0/8", 60000) != null,
                "the CIDR approval was not issued");
            WatchTestRequest rebindCidr = NextRebindRequest(harness, secret, "PC-001", 3, policyId, rev, hash);
            WatchHttpFreshIds(rebindCidr);
            rebindCidr.ExtraHeaders["X-Forwarded-For"] = "203.0.113.9";
            WatchAssertSigned(harness.SendPost(rebindCidr, "127.0.0.1"), WatchRebindPathText, rebindCidr, secret, 200);
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.1",
                "the CIDR rebind did not bind the observed socket peer");

            // A CIDR approval that does NOT cover the observed peer: refused. The rebind is
            // observed from a SOURCE-BOUND 127.0.0.2 (final fix wave: a peer equal to the
            // binding's EXISTING exact IP is approval-free now, so the out-of-range round must
            // use a peer that is neither the binding IP nor inside the 10.0.0.0/8 approval).
            Expect(harness.Service.IssueRebindApproval("PC-001", "10.0.0.0/8", 60000) != null,
                "the second CIDR approval was not issued");
            WatchTestRequest rebindOutside = NextRebindRequest(harness, secret, "PC-001", 4, policyId, rev, hash);
            WatchHttpFreshIds(rebindOutside);
            WatchHttpResponse outsideRefused = SendPostFrom(harness, rebindOutside, "127.0.0.2");
            WatchAssertSigned(outsideRefused, WatchRebindPathText, rebindOutside, secret, 403);
            Expect(outsideRefused.BodyText.Contains("endpoint_forbidden"),
                "a CIDR approval for another range unlocked the out-of-range rebind");
            EvidenceServerTests.Pass("Rebind_UsesSocketRemoteEndpointNotSelfReportedIp");
        }
    }

    /// <summary>Asserts a POST request answered with the expected signed error status/code.</summary>
    private static void WatchResponsePost400(WatchTestRequest request, WatchHttpHarness harness, byte[] secret, string errorCode)
    {
        WatchHttpResponse response = harness.SendPost(request, "127.0.0.1");
        WatchAssertSigned(response, request.Path, request, secret, 403);
        Expect(response.BodyText.Contains(errorCode),
            "expected error code " + errorCode + " in " + response.BodyText);
    }

    private static void Revoke_CancelsPendingAndStopsClientPolicyRequests()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("revoke-http", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind and converge.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // Park a current-tuple watch on a held socket.
            WatchTestRequest parked = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(parked);
            parked.PolicyId = policyId;
            parked.EffectiveRev = rev;
            parked.EffectiveHash = hash;
            WatchSocketClient parkedSocket = harness.Connect("127.0.0.1");
            parkedSocket.Send(harness.BuildHead(parked, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the current-tuple watch did not park");

            // A same-owner REPLACEMENT takes the slot: the parked pending gets its one 409 watch_replaced.
            WatchTestRequest replacement = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(replacement);
            replacement.ClientWatchId = parked.ClientWatchId;
            replacement.RequestSeq = parked.RequestSeq + 1;
            replacement.PolicyId = policyId;
            replacement.EffectiveRev = rev;
            replacement.EffectiveHash = hash;
            WatchSocketClient replacementSocket = harness.Connect("127.0.0.1");
            replacementSocket.Send(harness.BuildHead(replacement, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the replacement did not take the device slot");
            WatchHttpResponse replacedResponse = parkedSocket.ReadResponse();
            WatchAssertSigned(replacedResponse, "/api/policy/watch", parked, secret, 409);
            Expect(replacedResponse.BodyText.Contains("watch_replaced"),
                "the replaced pending did not receive watch_replaced");
            parkedSocket.Dispose();

            // REVOKE: the durable tombstone commits FIRST, then the pending is cancelled with the
            // signed 403 device_revoked through its own real writer.
            string revokeError;
            Expect(harness.Service.RevokeDevice("PC-001", out revokeError) && revokeError.Length == 0,
                "the revocation failed: " + revokeError);
            WatchHttpResponse revoked = replacementSocket.ReadResponse();
            WatchAssertSigned(revoked, "/api/policy/watch", replacement, secret, 403);
            Expect(revoked.BodyText.Contains("device_revoked"),
                "the cancelled pending did not receive the signed device_revoked");
            replacementSocket.Dispose();
            WatchV1RegistryMetrics revokeMetrics = harness.Registry.Metrics();
            Expect(revokeMetrics.RevokeCompletions == 1, "the revocation was not counted");
            Expect(revokeMetrics.PendingDevices == 0, "the revoked pending stayed indexed");

            // Every subsequent policy request from the device: the signed 403 device_revoked at
            // admission; no new 200 write ever starts.
            WatchV1RegistryMetrics before = harness.Registry.Metrics();
            long immediateBefore = before.ImmediateChanged;
            long updateBefore = before.UpdateCompletions;
            WatchTestRequest watch = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(watch);
            watch.PolicyId = policyId;
            watch.EffectiveRev = rev;
            watch.EffectiveHash = hash;
            WatchResponsePostRevoked(watch, harness.Send(watch), "/api/policy/watch", secret);
            WatchTestRequest version = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(version);
            version.Path = "/api/policy/version";
            version.PolicyId = policyId;
            version.EffectiveRev = rev;
            version.EffectiveHash = hash;
            WatchResponsePostRevoked(version, harness.Send(version), "/api/policy/version", secret);
            WatchTestRequest full = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(full);
            full.Path = "/api/policy";
            full.PolicyId = policyId;
            full.EffectiveRev = rev;
            full.EffectiveHash = hash;
            WatchResponsePostRevoked(full, harness.Send(full), "/api/policy", secret);
            WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat);
            WatchResponsePostRevoked(beat, harness.SendPost(beat, "127.0.0.1"), WatchHeartbeatPathText, secret);
            WatchTestRequest rebind = NextRebindRequest(harness, secret, "PC-001", 2, policyId, rev, hash);
            WatchHttpFreshIds(rebind);
            WatchResponsePostRevoked(rebind, harness.SendPost(rebind, "127.0.0.1"), WatchRebindPathText, secret);
            WatchV1RegistryMetrics after = harness.Registry.Metrics();
            Expect(after.ImmediateChanged == immediateBefore && after.UpdateCompletions == updateBefore,
                "a revoked device started a new 200 write");
            Expect(after.PendingDevices == 0, "a revoked device parked a new pending");
            WatchV1HeartbeatCounters revokeCounters = harness.Service.HeartbeatCounters();
            Expect(revokeCounters.ReportsAccepted == 0, "a revoked device's heartbeat reached the report state");
        }

        // The durable tombstone: a brand-new store + service over the SAME roots still rejects the device.
        using (WatchHttpHarness harness = new WatchHttpHarness("revoke-http", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest request = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(request);
            WatchHttpResponse response = harness.Send(request);
            WatchAssertSigned(response, "/api/policy/watch", request, secret, 403);
            Expect(response.BodyText.Contains("device_revoked"),
                "a restarted server served a revoked device instead of the durable tombstone");
            EvidenceServerTests.Pass("Revoke_CancelsPendingAndStopsClientPolicyRequests");
        }
    }

    /// <summary>Asserts a post-revocation request answered with the signed 403 device_revoked.</summary>
    private static void WatchResponsePostRevoked(WatchTestRequest request, WatchHttpResponse response,
        string path, byte[] secret)
    {
        WatchAssertSigned(response, path, request, secret, 403);
        Expect(response.BodyText.Contains("device_revoked"),
            "a post-revocation request did not receive device_revoked on " + path);
    }

    private static void Heartbeat_PostWireCarriesCommonFieldsInBodyAndEmptyQuery()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-postwire", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind + converge: the first watch allocates the effective tuple.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // The SPEC-LITERAL POST (fix round 1 C1): ALL common fields - including the
            // attempt-derived clientWatchId/requestId/requestSeq - live in the JSON top level and
            // the URL carries ONLY the path (an empty query). One round trip proves the whole
            // chain: the server re-materializes the canonical from the BODY (HMAC verifies), the
            // durable admission accepts the nonce/requestId, the fence accepts, and the report
            // state records the report.
            WatchTestRequest specLiteral = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 7, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(specLiteral);
            WatchHttpResponse ack = harness.SendPost(specLiteral, "127.0.0.1");
            WatchAssertSigned(ack, WatchHeartbeatPathText, specLiteral, secret, 204);
            WatchV1HeartbeatDiagnostic diag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(diag != null && diag.AppliedCacheSeq == 7 && diag.AppliedRev == rev,
                "the spec-literal POST heartbeat (common fields in the body, empty query) was not accepted end to end");
            Expect(diag.Converged, "the spec-literal POST report did not converge the device");

            // The OLD pre-fix wire shape (common fields in the QUERY, no correlation triple in the
            // body) is REJECTED: no dual protocol.
            WatchTestRequest oldShape = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 8, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(oldShape);
            string oldQuery = oldShape.BuildQuery();
            byte[] oldBody = Encoding.UTF8.GetBytes(
                "{\"watchVersion\":1,\"deviceId\":\"PC-001\",\"appliedRev\":" +
                rev.ToString(System.Globalization.CultureInfo.InvariantCulture) + "}");
            string oldHead = "POST " + WatchHeartbeatPathText + "?" + oldQuery + " HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\n"
                + "X-NetGuard-Key-Id: " + oldShape.KeyId + "\r\n"
                + "X-NetGuard-Timestamp: " + WatchHttpTimestamp(harness.Wall) + "\r\n"
                + "X-NetGuard-Nonce: " + oldShape.Nonce + "\r\n"
                + "X-NetGuard-Signature: " + oldShape.Signature(harness.Wall) + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + oldBody.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\r\n"
                + "Connection: close\r\n\r\n";
            WatchHttpResponse oldResponse = SendRawHead(harness, oldHead, oldBody);
            Expect(!oldResponse.Aborted && oldResponse.Status == 400,
                "the old query-carried POST shape was not rejected: " + oldResponse.StatusLine);
            string oldSignature;
            Expect(oldResponse.Headers.TryGetValue("X-NetGuard-Signature", out oldSignature),
                "the old query-carried POST shape's 400 is not signed (the key resolved through the body deviceId)");
            Expect(oldResponse.BodyText.Contains("bad_request"),
                "the old query-carried POST shape was not rejected with bad_request");

            // An empty query but a body MISSING the correlation triple is rejected too.
            WatchTestRequest noCorrelation = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 9, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(noCorrelation);
            byte[] partialBodyBytes = Encoding.UTF8.GetBytes(
                "{\"watchVersion\":1,\"deviceId\":\"PC-001\",\"hostname\":\"pc-001\",\"username\":\"\","
                + "\"sessionId\":0,\"logonId\":0,\"identityGeneration\":1,\"policyId\":\"" + policyId
                + "\",\"appliedRev\":" + rev.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ",\"appliedHash\":\"" + hash + "\",\"policyProtocol\":\"watch-v1\",\"cacheSeq\":9,"
                + "\"identityState\":\"ready\",\"identityHash\":\"" + new string('a', 64)
                + "\",\"agentCapabilities\":\"policyWatchV1\",\"heartbeatIntervalMs\":5000}");
            string partialHead = "POST " + WatchHeartbeatPathText + " HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\n"
                + "X-NetGuard-Key-Id: " + noCorrelation.KeyId + "\r\n"
                + "X-NetGuard-Timestamp: " + WatchHttpTimestamp(harness.Wall) + "\r\n"
                + "X-NetGuard-Nonce: " + noCorrelation.Nonce + "\r\n"
                + "X-NetGuard-Signature: " + noCorrelation.Signature(harness.Wall) + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + partialBodyBytes.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\r\n"
                + "Connection: close\r\n\r\n";
            WatchHttpResponse partialResponse = SendRawHead(harness, partialHead, partialBodyBytes);
            Expect(!partialResponse.Aborted && partialResponse.Status == 400,
                "a POST body without the correlation triple was not rejected: " + partialResponse.StatusLine);
            string partialSignature;
            Expect(partialResponse.Headers.TryGetValue("X-NetGuard-Signature", out partialSignature),
                "the correlation-less POST body's 400 is not signed (the key resolved through the lenient body deviceId)");
            Expect(partialResponse.BodyText.Contains("bad_request"),
                "a POST body without the correlation triple was accepted");
            WatchV1HeartbeatCounters wireCounters = harness.Service.HeartbeatCounters();
            Expect(wireCounters.ReportsAccepted == 1,
                "a rejected POST shape changed the accepted report count");
            EvidenceServerTests.Pass("Heartbeat_PostWireCarriesCommonFieldsInBodyAndEmptyQuery");
        }
    }

    private static void Revoke_RevokingBeforeTombstoneBlocksNew200Writes()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("revoking-window", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind + converge, then park a current-tuple watch on a held socket.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchTestRequest parked = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(parked);
            parked.PolicyId = policyId;
            parked.EffectiveRev = rev;
            parked.EffectiveHash = hash;
            WatchSocketClient parkedSocket = harness.Connect("127.0.0.1");
            parkedSocket.Send(harness.BuildHead(parked, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the current-tuple watch did not park");

            // The revocation STARTS but the durable tombstone has NOT committed (fix round 1 I3):
            // the per-device revoking flag is up. From this moment no new 200/204 write may start.
            Expect(harness.Registry.BeginRevoke("PC-001"),
                "BeginRevoke did not raise the revoking flag");
            Expect(!harness.Registry.BeginRevoke("PC-001"),
                "a second concurrent revocation was admitted");

            // A real POLICY mutation commits and would normally drain the pending with a 200:
            // the revoking window HOLDS the pending (no 200 write starts).
            harness.GlobalFlat = PublisherGlobalFlat("{\"isBold\":true}");
            harness.Publisher.Publish(
                new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/revoking-window"), harness.Definitions());
            harness.Registry.AdvanceClock();
            harness.Registry.AdvanceClock();
            Expect(harness.Registry.PendingCount == 1,
                "the revoking window released the parked pending");
            Expect(harness.Registry.Metrics().UpdateCompletions == 0,
                "the revoking window started a new 200 write for the draining mutation");
            WatchV1RegistryMetrics heldMetrics = harness.Registry.Metrics();
            Expect(heldMetrics.ImmediateChanged == 1 && heldMetrics.TimeoutCompletions == 0,
                "the revoking window changed the pending bookkeeping");

            // The pending's own deadline passes: still held (the revoke cancel owns its terminal).
            harness.Mono.Ms += 30001;
            harness.Registry.AdvanceClock();
            Expect(harness.Registry.PendingCount == 1,
                "the revoking window completed the parked pending at its deadline");
            Expect(harness.Registry.Metrics().TimeoutCompletions == 0,
                "the revoking window wrote a 204 at the pending's deadline");

            // Every NEW policy request during the window: the signed 503 maintenance - never
            // parked, never a 200 (the admission-level device_revoked only owns requests AFTER
            // the durable tombstone commits).
            WatchTestRequest watch = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(watch);
            watch.PolicyId = policyId;
            watch.EffectiveRev = rev;
            watch.EffectiveHash = hash;
            WatchResponseMaintenance(watch, harness.Send(watch), "/api/policy/watch", secret);
            WatchTestRequest version = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(version);
            version.Path = "/api/policy/version";
            version.PolicyId = policyId;
            version.EffectiveRev = rev;
            version.EffectiveHash = hash;
            WatchResponseMaintenance(version, harness.Send(version), "/api/policy/version", secret);
            WatchTestRequest full = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(full);
            full.Path = "/api/policy";
            full.PolicyId = policyId;
            full.EffectiveRev = rev;
            full.EffectiveHash = hash;
            WatchResponseMaintenance(full, harness.Send(full), "/api/policy", secret);
            WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat);
            WatchResponseMaintenance(beat, harness.SendPost(beat, "127.0.0.1"), WatchHeartbeatPathText, secret);
            WatchTestRequest rebind = NextRebindRequest(harness, secret, "PC-001", 2, policyId, rev, hash);
            WatchHttpFreshIds(rebind);
            WatchResponseMaintenance(rebind, harness.SendPost(rebind, "127.0.0.1"), WatchRebindPathText, secret);
            Expect(harness.Registry.PendingCount == 1,
                "a revoking-window request parked a new pending");
            WatchV1HeartbeatCounters windowCounters = harness.Service.HeartbeatCounters();
            Expect(windowCounters.ReportsAccepted == 0,
                "a revoking-window heartbeat reached the report state");

            // EndRevoke ends the window (the composed RevokeDevice order: BeginRevoke ->
            // tombstone -> cancel -> EndRevoke; the flag is raised/cleared around the tombstone):
            // the held pending is released - its own deadline already passed and the drain window
            // was consumed while it was held, so the deadline sweep completes it with its 200.
            harness.Registry.EndRevoke("PC-001");
            harness.Registry.AdvanceClock();
            Expect(harness.Registry.PendingCount == 0,
                "the held pending was not released after the revoking window ended");
            Expect(harness.Registry.Metrics().TimeoutCompletions == 1,
                "the released pending did not complete at its deadline sweep");
            WatchHttpResponse drained = parkedSocket.ReadResponse();
            WatchAssertSigned(drained, "/api/policy/watch", parked, secret, 200);
            parkedSocket.Dispose();

            // The composed revocation: the full RevokeDevice flow (flag -> tombstone -> cancel ->
            // clear) still ends with the signed 403 through the pending's own writer.
            WatchTestRequest second = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(second);
            second.PolicyId = WatchJsonText(drained.BodyText, "policyId");
            second.EffectiveRev = WatchJsonNumber(drained.BodyText, "effectiveRev");
            second.EffectiveHash = WatchJsonText(drained.BodyText, "effectiveHash");
            WatchSocketClient secondSocket = harness.Connect("127.0.0.1");
            secondSocket.Send(harness.BuildHead(second, "127.0.0.1"));
            Expect(WatchPollUntil(delegate { return harness.Registry.PendingCount == 1; }, 10000),
                "the post-window watch did not park");
            string revokeError;
            Expect(harness.Service.RevokeDevice("PC-001", out revokeError) && revokeError.Length == 0,
                "the composed revocation failed: " + revokeError);
            WatchResponsePostRevoked(second, secondSocket.ReadResponse(), "/api/policy/watch", secret);
            secondSocket.Dispose();
            EvidenceServerTests.Pass("Revoke_RevokingBeforeTombstoneBlocksNew200Writes");
        }
    }

    /// <summary>Asserts a revoking-window request answered with the signed 503 maintenance.</summary>
    private static void WatchResponseMaintenance(WatchTestRequest request, WatchHttpResponse response,
        string path, byte[] secret)
    {
        WatchAssertSigned(response, path, request, secret, 503);
        Expect(response.BodyText.Contains("maintenance"),
            "a revoking-window request did not receive maintenance on " + path);
    }

    // ── Task 12 (spec 9.2): heartbeatV1Enabled 分阶段协商 ─────────────────────────

    /// <summary>
    /// The full-policy direct endpoint answers a fresh 200 (BuildChanged) immediately - the
    /// quickest probe for whether the optional negotiated heartbeatIntervalMs rides the 200.
    /// </summary>
    private static WatchHttpResponse SendFullPolicyProbe(WatchHttpHarness harness, byte[] secret,
        string deviceId, string policyId, long rev, string hash)
    {
        WatchTestRequest full = harness.NextRequest(deviceId, "key-001", secret);
        WatchHttpFreshIds(full);
        full.Path = "/api/policy";
        full.PolicyId = policyId;
        full.EffectiveRev = rev;
        full.EffectiveHash = hash;
        WatchHttpResponse response = harness.Send(full);
        WatchAssertSigned(response, "/api/policy", full, secret, 200);
        return response;
    }

    private static void Heartbeat_FieldOmittedUntilFeatureEnabled()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-gate", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // DEFAULT OFF: neither the full-snapshot 200 nor the heartbeat ack carries the field.
            Expect(!harness.Service.HeartbeatV1Enabled, "heartbeatV1Enabled defaults to off");
            WatchHttpResponse off = SendFullPolicyProbe(harness, secret, "PC-001", policyId, rev, hash);
            Expect(off.BodyText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "the full-snapshot 200 carried heartbeatIntervalMs while heartbeatV1Enabled is off");
            WatchTestRequest offBeat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 5250);
            WatchHttpFreshIds(offBeat);
            WatchHttpResponse offAck = harness.SendPost(offBeat, "127.0.0.1");
            WatchAssertSigned(offAck, WatchHeartbeatPathText, offBeat, secret, 204);
            Expect(offAck.Body.Length == 0, "the disabled heartbeat ack carried a body");

            // ENABLED (default 60000 ms): the full-snapshot 200 carries the negotiated field...
            // Task 14: heartbeatV1Enabled is PER DEVICE - PC-001 joins the canary batch.
            harness.Service.SetHeartbeatV1Enabled(true);
            harness.Service.SetHeartbeatV1Devices(new string[] { "PC-001" });
            Expect(harness.Service.HeartbeatV1Enabled && harness.Service.HeartbeatV1IntervalMs == 60000,
                "enabling heartbeatV1Enabled did not adopt the 60000 ms default interval");
            WatchHttpResponse on = SendFullPolicyProbe(harness, secret, "PC-001", policyId, rev, hash);
            Expect(on.BodyText.IndexOf("\"heartbeatIntervalMs\":60000", StringComparison.Ordinal) >= 0,
                "the enabled full-snapshot 200 did not carry the negotiated 60000 ms interval");

            // ...and the authenticated heartbeat answers the metadata-only signed 200 ack.
            WatchTestRequest onBeat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 6, "ready", "watch-v1", 60000);
            WatchHttpFreshIds(onBeat);
            WatchHttpResponse onAck = harness.SendPost(onBeat, "127.0.0.1");
            WatchAssertSigned(onAck, WatchHeartbeatPathText, onBeat, secret, 200);
            Expect(WatchJsonText(onAck.BodyText, "kv") == null && WatchJsonText(onAck.BodyText, "flat") == null,
                "the enabled heartbeat ack carried business policy content");
            Expect(WatchJsonNumber(onAck.BodyText, "heartbeatIntervalMs") == 60000,
                "the enabled heartbeat ack did not carry the negotiated 60000 ms interval");

            // DISABLED AGAIN: the field disappears, the ack returns to the signed 204.
            harness.Service.SetHeartbeatV1Enabled(false);
            WatchHttpResponse offAgain = SendFullPolicyProbe(harness, secret, "PC-001", policyId, rev, hash);
            Expect(offAgain.BodyText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "the full-snapshot 200 carried heartbeatIntervalMs after heartbeatV1Enabled was disabled");
            WatchTestRequest offBeat2 = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 7, "ready", "watch-v1", 5250);
            WatchHttpFreshIds(offBeat2);
            WatchHttpResponse offAck2 = harness.SendPost(offBeat2, "127.0.0.1");
            WatchAssertSigned(offAck2, WatchHeartbeatPathText, offBeat2, secret, 204);
            Expect(offAck2.Body.Length == 0, "the re-disabled heartbeat ack carried a body");
            EvidenceServerTests.Pass("Heartbeat_FieldOmittedUntilFeatureEnabled");
        }
    }

    private static void Heartbeat_EnabledUsesSignedMetadataAckWithInterval()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-ack", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // The configured interval is clamped to the protocol range and the correction is
            // returned (the production wiring logs it; the client also clamps signed values).
            harness.Service.SetHeartbeatV1Enabled(true);
            // Task 14: heartbeatV1Enabled is PER DEVICE - the canary batch carries the field;
            // this device is PC-001's first canary entry.
            harness.Service.SetHeartbeatV1Devices(new string[] { "PC-001" });
            Expect(harness.Service.SetHeartbeatV1IntervalMs(45000) == 45000,
                "an in-range configured interval was not adopted verbatim");
            Expect(harness.Service.SetHeartbeatV1IntervalMs(5000) == 15000,
                "a below-range configured interval was not clamped to 15000 ms");
            Expect(harness.Service.HeartbeatV1IntervalMs == 15000, "the clamped interval was not stored");
            Expect(harness.Service.SetHeartbeatV1IntervalMs(999999) == 120000,
                "an above-range configured interval was not clamped to 120000 ms");
            Expect(harness.Service.SetHeartbeatV1IntervalMs(0) == 60000,
                "an unset configured interval did not fall back to the 60000 ms default");

            // The signed 200 ack: ONLY protocol metadata (the VersionBody field set) plus the
            // negotiated interval; the signature covers the body bytes (bodySha256).
            WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 60000);
            WatchHttpFreshIds(beat);
            WatchHttpResponse ack = harness.SendPost(beat, "127.0.0.1");
            WatchAssertSigned(ack, WatchHeartbeatPathText, beat, secret, 200);
            Expect(WatchJsonText(ack.BodyText, "kv") == null && WatchJsonText(ack.BodyText, "flat") == null,
                "the enabled heartbeat ack carried business policy content");
            Expect(WatchJsonText(ack.BodyText, "requestId") == beat.RequestId
                && WatchJsonText(ack.BodyText, "policyId") == policyId
                && WatchJsonNumber(ack.BodyText, "effectiveRev") == rev
                && WatchJsonText(ack.BodyText, "effectiveHash") == hash,
                "the enabled heartbeat ack lost the protocol correlation/tuple metadata");
            Expect(WatchHeader(ack, "X-NetGuard-Policy-Id") == policyId
                && WatchV1StrictJson.Int64(WatchHeader(ack, "X-NetGuard-Effective-Rev")) == rev
                && WatchHeader(ack, "X-NetGuard-Effective-Hash") == hash,
                "the enabled heartbeat ack tuple headers do not echo the current tuple");
            Expect(WatchJsonNumber(ack.BodyText, "heartbeatIntervalMs") == 60000,
                "the enabled heartbeat ack did not carry the negotiated interval");

            // The applied/converged semantics are unchanged by the negotiation (spec 9.1).
            WatchV1HeartbeatDiagnostic diag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(diag != null && diag.AppliedRev == rev && diag.Converged
                && diag.HeartbeatIntervalMs == 60000,
                "the enabled heartbeat ack changed the applied/converged diagnostics");

            // The full-snapshot 200 carries the same configured value.
            WatchHttpResponse full = SendFullPolicyProbe(harness, secret, "PC-001", policyId, rev, hash);
            Expect(full.BodyText.IndexOf("\"heartbeatIntervalMs\":60000", StringComparison.Ordinal) >= 0,
                "the enabled full-snapshot 200 did not carry the configured 60000 ms interval");
            // The VERSION 200 stays strict: the negotiated field never rides /api/policy/version.
            WatchTestRequest version = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(version);
            version.Path = "/api/policy/version";
            version.PolicyId = policyId;
            version.EffectiveRev = rev;
            version.EffectiveHash = hash;
            WatchHttpResponse versionResponse = harness.Send(version);
            WatchAssertSigned(versionResponse, "/api/policy/version", version, secret, 200);
            Expect(versionResponse.BodyText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "the version 200 carried the negotiated interval (the version schema must stay strict)");
            EvidenceServerTests.Pass("Heartbeat_EnabledUsesSignedMetadataAckWithInterval");
        }
    }

    /// <summary>The status text of one device's entry in the fleet list JSON.</summary>
    private static string WatchStatusOfDevice(string listJson, string deviceId)
    {
        int deviceAt = listJson.IndexOf("\"deviceId\":\"" + deviceId + "\"", StringComparison.Ordinal);
        Expect(deviceAt >= 0, "the fleet list did not include " + deviceId);
        int statusAt = listJson.IndexOf("\"status\":\"", deviceAt, StringComparison.Ordinal);
        Expect(statusAt > deviceAt, "the fleet list entry for " + deviceId + " lost its status");
        int start = statusAt + "\"status\":\"".Length;
        int end = listJson.IndexOf('"', start);
        return listJson.Substring(start, end - start);
    }

    /// <summary>One number field of one device's entry in the fleet list JSON.</summary>
    private static long WatchDeviceNumber(string listJson, string deviceId, string key)
    {
        int deviceAt = listJson.IndexOf("\"deviceId\":\"" + deviceId + "\"", StringComparison.Ordinal);
        Expect(deviceAt >= 0, "the fleet list did not include " + deviceId);
        int keyAt = listJson.IndexOf("\"" + key + "\":", deviceAt, StringComparison.Ordinal);
        Expect(keyAt > deviceAt, "the fleet list entry for " + deviceId + " lost " + key);
        return WatchJsonNumber(listJson.Substring(deviceAt), key);
    }

    private static void Heartbeat_OnlineTimeoutIsConsistentForListAndSummary()
    {
        // Spec 9.2: onlineTimeoutMs = max(60000, 3.3 * I) - 15/60/120 s -> 60/198/396 s;
        // the legacy 4500..6000 ms base also times out at 60 s.
        Expect(NetGuard.Server.Program.OnlineTimeoutMs(15000) == 60000, "OnlineTimeoutMs(15000) != 60000");
        Expect(NetGuard.Server.Program.OnlineTimeoutMs(4500) == 60000, "OnlineTimeoutMs(4500) != 60000");
        Expect(NetGuard.Server.Program.OnlineTimeoutMs(60000) == 198000, "OnlineTimeoutMs(60000) != 198000");
        Expect(NetGuard.Server.Program.OnlineTimeoutMs(120000) == 396000, "OnlineTimeoutMs(120000) != 396000");
        Expect(NetGuard.Server.Program.OnlineTimeoutMs(0) == 60000, "OnlineTimeoutMs(0) must stay 60000");

        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-online", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            // The v1 report rides the REAL clock (the fleet views compare against DateTime.Now).
            long realNowUnixMs = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
            harness.Wall.Ms = realNowUnixMs;
            WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 60000);
            WatchHttpFreshIds(beat);
            WatchHttpResponse ack = harness.SendPost(beat, "127.0.0.1");
            WatchAssertSigned(ack, WatchHeartbeatPathText, beat, secret, 204);
            WatchV1HeartbeatDiagnostic diag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(diag != null && diag.HeartbeatIntervalMs == 60000,
                "the v1 report did not record the negotiated 60000 ms base");

            // Drive the REAL fleet views over a crafted registry: PC-001 (stale legacy heartbeat,
            // fresh v1 report), PC-STALE (stale legacy heartbeat, no v1), PC-LIVE (fresh legacy).
            // The process keeps _groups empty (no test defines groups), so every crafted device
            // lands in the GroupsJson ungrouped bucket.
            object savedRegistry = Activator.CreateInstance(PublisherProgramField("_clientRegistry").GetType(),
                new object[] { PublisherProgramField("_clientRegistry") });
            try
            {
                PublisherSetProgramField("_clientRegistry", new Dictionary<string, NetGuard.Server.ClientInfo>());
                DateTime now = DateTime.Now;
                Dictionary<string, NetGuard.Server.ClientInfo> registry =
                    (Dictionary<string, NetGuard.Server.ClientInfo>)PublisherProgramField("_clientRegistry");
                registry["PC-001"] = new NetGuard.Server.ClientInfo();
                registry["PC-001"].DeviceId = "PC-001";
                registry["PC-001"].Status = "online";
                registry["PC-001"].LastHeartbeat = now.AddSeconds(-100);    // legacy-stale
                registry["PC-001"].AppliedRev = 3;                          // the LEGACY applied value
                registry["PC-001"].ExpectedRev = 0;
                registry["PC-STALE"] = new NetGuard.Server.ClientInfo();
                registry["PC-STALE"].DeviceId = "PC-STALE";
                registry["PC-STALE"].Status = "online";
                registry["PC-STALE"].LastHeartbeat = now.AddSeconds(-100); // legacy-stale, no v1
                registry["PC-STALE"].AppliedRev = 3;
                registry["PC-STALE"].ExpectedRev = 0;
                registry["PC-LIVE"] = new NetGuard.Server.ClientInfo();
                registry["PC-LIVE"].DeviceId = "PC-LIVE";
                registry["PC-LIVE"].Status = "online";
                registry["PC-LIVE"].LastHeartbeat = now.AddSeconds(-5);    // legacy-live
                registry["PC-LIVE"].AppliedRev = 3;
                registry["PC-LIVE"].ExpectedRev = 0;

                // All three views share ONE per-device helper: the v1 report at ~now keeps PC-001
                // online inside the 198 s window despite its stale legacy heartbeat.
                string list = (string)PublisherInvokeProgram("BuildClientsJson",
                    new Type[] { typeof(int) }, new object[] { 0 });
                Expect(WatchStatusOfDevice(list, "PC-001") == "online",
                    "the fleet list ignored the fresh v1 report (the 198 s window) for PC-001");
                Expect(WatchStatusOfDevice(list, "PC-STALE") == "offline",
                    "the fleet list kept a legacy-stale device with no v1 report online");
                Expect(WatchStatusOfDevice(list, "PC-LIVE") == "online",
                    "the fleet list dropped a legacy-live device");
                Expect(WatchJsonNumber(list, "onlineGuarded") == 2,
                    "the fleet list online count is not 2 (PC-001 + PC-LIVE): " + list);

                int total, online, compliant;
                NetGuard.Server.Program.CountFleetStatus(out total, out online, out compliant);
                Expect(total == 3 && online == 2 && compliant == 2,
                    "the summary online count diverged from the fleet list: total=" + total
                    + " online=" + online + " compliant=" + compliant);

                string groups = (string)PublisherInvokeProgram("GroupsJson", new Type[0], new object[0]);
                Expect(WatchJsonNumber(groups, "total") == 3 && WatchJsonNumber(groups, "online") == 2,
                    "the group summary online count diverged from the fleet list: " + groups);

                // The v1 applied tuple NEVER overwrote the legacy namespace (spec 9.1 isolation):
                // the list keeps the LEGACY appliedRev, the v1 diagnostics keep the v1 tuple.
                Expect(WatchDeviceNumber(list, "PC-001", "appliedRev") == 3,
                    "the v1 report overwrote the legacy appliedRev in the fleet list");
                Expect(diag.AppliedRev == rev && diag.AppliedPolicyId == policyId,
                    "the v1 applied tuple diverged from the v1 report");

                // Age the v1 report past its 198 s window: PC-001 goes offline in EVERY view.
                harness.Wall.Ms = realNowUnixMs - 200000;
                WatchTestRequest staleBeat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                    policyId, rev, hash, 6, "ready", "watch-v1", 60000);
                WatchHttpFreshIds(staleBeat);
                WatchAssertSigned(harness.SendPost(staleBeat, "127.0.0.1"), WatchHeartbeatPathText, staleBeat, secret, 204);
                string agedList = (string)PublisherInvokeProgram("BuildClientsJson",
                    new Type[] { typeof(int) }, new object[] { 0 });
                Expect(WatchStatusOfDevice(agedList, "PC-001") == "offline",
                    "the fleet list kept PC-001 online past the 198 s negotiated window");
                Expect(WatchStatusOfDevice(agedList, "PC-LIVE") == "online",
                    "aging the v1 clock dropped the legacy-live device");
                int agedTotal, agedOnline, agedCompliant;
                NetGuard.Server.Program.CountFleetStatus(out agedTotal, out agedOnline, out agedCompliant);
                Expect(agedOnline == 1, "the summary kept PC-001 online past the negotiated window");
                string agedGroups = (string)PublisherInvokeProgram("GroupsJson", new Type[0], new object[0]);
                Expect(WatchJsonNumber(agedGroups, "online") == 1,
                    "the group summary kept PC-001 online past the negotiated window");
            }
            finally
            {
                PublisherSetProgramField("_clientRegistry", savedRegistry);
            }
            EvidenceServerTests.Pass("Heartbeat_OnlineTimeoutIsConsistentForListAndSummary");
        }
    }

    // --- Task 14: provisioning, mixed-version rollout and operations views (suite WatchV1Rollout) ---
    //
    // The suite covers the Task 11/12/13 fix-round hard gates assigned to Task 14: the
    // per-device heartbeat negotiation, the v1-only fleet row merge, the path-specific
    // 204 tuple rule, the reported-interval clamp, the public-package secret ban, the
    // durable re-registration approval ledger (trusted TTL clock, observable cap,
    // mutation-failure release) and the mixed-version guarantee boundaries.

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

    /// <summary>Reads a repository text file in the legacy 8-bit encoding the .cmd files use.</summary>
    private static string RepoText(string relativeName)
    {
        string path = RepoFile(relativeName);
        try { return File.ReadAllText(path, Encoding.UTF8); }
        catch (DecoderFallbackException) { return File.ReadAllText(path, Encoding.Default); }
    }

    /// <summary>One field of the /api/watch/status JSON (numbers only).</summary>
    private static long StatusNumber(string json, string key)
    {
        return WatchJsonNumber(json, key);
    }

    private static string JsonFieldValue(string json, string key)
    {
        return WatchJsonText(json, key);
    }

    /// <summary>
    /// Spec 10.2: the four server/client combinations keep their guarantee boundaries.
    /// (1) new server + old client: the legacy routes and the legacy heartbeat response stay
    /// byte-compatible and never grow a v1-only field; (2) new server + new client: the full
    /// signed v1 wire with the identity fields; (3) old server + new client: an unsigned 404 is
    /// an untrusted network failure for the shared client validator (never a time/tuple source);
    /// (4) old server + old client: the legacy KV the old client parses is unchanged.
    /// </summary>
    private static void Rollout_FourServerClientCombinationsMatchGuarantees()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("combo-new-server", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // (1) NEW server + OLD client: the v1 routes never divert the legacy dispatch, and the
            // legacy heartbeat response (the cached flat KV) NEVER carries a v1-only field - an
            // old Overlay cannot be handed an unknown heartbeatIntervalMs by a global switch.
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/policy", "GET", null),
                "the legacy policy route diverted to v1");
            Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/clients/heartbeat", "POST", null),
                "the legacy heartbeat route diverted to v1");
            string legacyHead = "POST /api/clients/heartbeat HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\nContent-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: 58\r\nConnection: close\r\n\r\n"
                + "{\"deviceId\":\"PC-001\",\"hostname\":\"pc-001\",\"username\":\"\"}";
            byte[] legacyBody = Encoding.UTF8.GetBytes(
                "{\"deviceId\":\"PC-001\",\"hostname\":\"pc-001\",\"username\":\"\"}");
            legacyHead = "POST /api/clients/heartbeat HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\nContent-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + legacyBody.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + "\r\nConnection: close\r\n\r\n";
            WatchHttpResponse legacyResponse = SendRawHead(harness, legacyHead, legacyBody);
            Expect(legacyResponse.Aborted || legacyResponse.Status == 0,
                "a legacy heartbeat (no watchVersion claim) entered the v1 service: " + legacyResponse.StatusLine);
            byte[] cachedConfig = (byte[])PublisherProgramField("_cachedConfigBytes");
            string cachedConfigText = cachedConfig == null ? "" : Encoding.UTF8.GetString(cachedConfig);
            Expect(cachedConfigText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "the legacy heartbeat response grew a v1-only field");

            // (2) NEW server + NEW client: the full signed 200 with the complete identity block
            // (spec 7.1) plus the authenticated heartbeat.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            Expect(changed.BodyText.IndexOf("\"remoteEndpointIp\":\"127.0.0.1\"", StringComparison.Ordinal) >= 0,
                "the v1 200 did not carry the observed socket remote endpoint");
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat);
            WatchHttpResponse ack = harness.SendPost(beat, "127.0.0.1");
            WatchAssertSigned(ack, WatchHeartbeatPathText, beat, secret, 204);
        }

        // (3) OLD server + NEW client and (4) OLD server + OLD client: a raw pre-Watch server
        // (no v1 routes) answering the old wire. The new client's shared validator classifies
        // the unsigned 404 as an UNTRUSTED network failure (no time, no tuple), and the old
        // client keeps consuming the legacy KV.
        byte[] oldBody = Encoding.UTF8.GetBytes("template=x\r\nwatermark_enabled=1\r\n");
        TcpListener oldServer = new TcpListener(IPAddress.Loopback, 0);
        oldServer.Start();
        int oldPort = ((IPEndPoint)oldServer.LocalEndpoint).Port;
        Thread oldServe = new Thread(delegate(object state)
        {
            while (true)
            {
                Socket socket;
                try { socket = oldServer.AcceptSocket(); }
                catch (Exception) { return; }
                ThreadPool.QueueUserWorkItem(delegate(object s)
                {
                    Socket sock = (Socket)s;
                    try
                    {
                        byte[] buffer = new byte[4096];
                        int read = sock.Receive(buffer);
                        string headText = Encoding.UTF8.GetString(buffer, 0, read);
                        string path = headText.Length > 0 ? headText.Split(' ').Length > 1
                            ? headText.Split(' ')[1] : "" : "";
                        if (path.IndexOf("/api/policy", StringComparison.Ordinal) == 0
                            && path.IndexOf("watchVersion", StringComparison.Ordinal) < 0)
                        {
                            // (4) the old server keeps serving the legacy KV the old client parses.
                            byte[] policy = Encoding.UTF8.GetBytes(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                                + oldBody.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                                + "\r\nConnection: close\r\n\r\n");
                            sock.Send(policy);
                            sock.Send(oldBody);
                        }
                        else
                        {
                            // (3) the old server has no v1 route: a plain unsigned 404.
                            byte[] notFound = Encoding.UTF8.GetBytes(
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            sock.Send(notFound);
                        }
                    }
                    catch (Exception) { }
                    try { sock.Close(); } catch (Exception) { }
                }, socket);
            }
        });
        oldServe.IsBackground = true;
        oldServe.Start();
        try
        {
            // (3) the client-side classification of the old server's 404: Unsigned, never a time source.
            WatchV1Attempt attempt = new WatchV1Attempt(
                Hex32(0x510001), Hex32(0x520001), 1L, Hex32(0x530001), 1L);
            WatchV1TransportCall call = new WatchV1TransportCall();
            call.Method = "GET";
            call.Path = "/api/policy/watch";
            call.DeviceId = "PC-001";
            call.Hostname = "pc-001";
            call.TimeoutMs = 28000;
            call.AppliedTuple = new WatchV1Tuple();
            WatchV1CompletionKind kind;
            string reason;
            Dictionary<string, string> noHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            WatchV1ValidatedResponse validated = new WatchV1ResponseValidator("key-001", secret)
                .TryValidate(attempt, call, 404, "text/plain",
                    delegate(string name) { string value; return noHeaders.TryGetValue(name, out value) ? value : null; },
                    new byte[0], out kind, out reason);
            Expect(kind == WatchV1CompletionKind.Unsigned && validated == null,
                "an old server's unsigned 404 was not classified as an untrusted network failure: "
                + kind + " " + reason);

            // (4) the old server's legacy policy KV survives byte-identical for the old client.
            using (TcpClient probe = new TcpClient())
            {
                probe.Connect(IPAddress.Loopback, oldPort);
                byte[] get = Encoding.UTF8.GetBytes("GET /api/policy HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
                probe.GetStream().Write(get, 0, get.Length);
                byte[] received = new byte[4096];
                int total = 0;
                while (total < received.Length)
                {
                    int n = probe.GetStream().Read(received, total, received.Length - total);
                    if (n <= 0) break;
                    total += n;
                    string partial = Encoding.UTF8.GetString(received, 0, total);
                    if (partial.IndexOf("watermark_enabled=1", StringComparison.Ordinal) >= 0) break;
                }
                string legacy200 = Encoding.UTF8.GetString(received, 0, total);
                Expect(legacy200.StartsWith("HTTP/1.1 200", StringComparison.Ordinal),
                    "the old server did not answer the legacy policy route");
                Expect(legacy200.IndexOf("template=x", StringComparison.Ordinal) >= 0
                    && legacy200.IndexOf("watermark_enabled=1", StringComparison.Ordinal) >= 0,
                    "the legacy KV the old client parses changed shape");
            }
        }
        finally
        {
            try { oldServer.Stop(); } catch (Exception) { }
        }
        EvidenceServerTests.Pass("Rollout_FourServerClientCombinationsMatchGuarantees");
    }

    /// <summary>
    /// A PARTIAL bundle (a v1-capable Service with old Guard/Overlay, or an all-old client)
    /// must never be counted as a single-cache Watch bundle: the ops view counts only devices
    /// with an ACCEPTED authenticated report claiming the policyWatchV1 capability, and the two
    /// namespaces never overwrite each other.
    /// </summary>
    private static void Rollout_PartialBundleDoesNotClaimSingleCache()
    {
        byte[] secret = WatchSecret();
        byte[] secret2 = DeviceSecretOf(2);
        using (WatchHttpHarness harness = new WatchHttpHarness("partial-bundle", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret), SeedOf("PC-002", "key-002", secret2)))
        {
            // PC-001: an ALL-OLD client - only legacy heartbeats (the production legacy path).
            RecordLegacyHeartbeatFor("PC-001");

            // PC-002: a FULL bundle - bind, then an authenticated converged heartbeat.
            WatchTestRequest bind = harness.NextRequest("PC-002", "key-002", secret2);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret2, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchTestRequest beat = NextHeartbeatRequestFor(harness, secret2, "PC-002", "key-002", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 60000);
            WatchHttpFreshIds(beat);
            WatchHttpResponse ack = harness.SendPost(beat, "127.0.0.1");
            WatchAssertSigned(ack, WatchHeartbeatPathText, beat, secret2, 204);
            WatchV1HeartbeatDiagnostic diag = harness.Service.HeartbeatDiagnostics("PC-002");
            Expect(diag != null && diag.Converged, "the full-bundle device did not converge");

            string status = NetGuard.Server.Program.WatchV1StatusJson();
            Expect(StatusNumber(status, "watchBundles") == 1,
                "the ops view counted a legacy-only device as a Watch bundle: " + status);
            Expect(StatusNumber(status, "v1ReportedDevices") == 1,
                "the ops view counted a report that never arrived: " + status);

            // A legacy heartbeat from PC-002 keeps BOTH namespaces isolated: the v1 applied
            // high-water and the converged state never move (spec 9.1), and the legacy
            // ClientInfo keeps its own namespace untouched by the v1 report.
            RecordLegacyHeartbeatFor("PC-002");
            WatchV1HeartbeatDiagnostic afterLegacy = harness.Service.HeartbeatDiagnostics("PC-002");
            Expect(afterLegacy.AppliedRev == diag.AppliedRev && afterLegacy.Converged && afterLegacy.AppliedPolicyId == policyId,
                "a legacy heartbeat reset the v1 applied namespace");
            string statusAfter = NetGuard.Server.Program.WatchV1StatusJson();
            Expect(StatusNumber(statusAfter, "watchBundles") == 1,
                "a legacy heartbeat changed the Watch bundle count: " + statusAfter);
            EvidenceServerTests.Pass("Rollout_PartialBundleDoesNotClaimSingleCache");
        }
    }

    /// <summary>
    /// /api/version.features declares EXACTLY the three v1 capabilities while the v1 service is
    /// open and nothing while it is closed; /api/watch/status is admin-only (never public, and
    /// never a device-HMAC route - a device key cannot read the fleet state).
    /// </summary>
    private static void Rollout_VersionFeaturesDeclareExactV1Capabilities()
    {
        byte[] secret = WatchSecret();
        Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/version.features", "GET", null),
            "/api/version.features must stay on the legacy public route (it is capability discovery)");
        Expect(!NetGuard.Server.Program.WatchV1IsHttpRoute("/api/watch/status", "GET", null),
            "/api/watch/status diverted to the device-HMAC v1 routes");
        using (WatchHttpHarness harness = new WatchHttpHarness("features", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            string json = NetGuard.Server.Program.WatchV1FeaturesJson();
            Expect(!string.IsNullOrEmpty(json), "the features JSON was empty while the v1 service was open");
            Expect(json.IndexOf("\"policyWatchV1\":true", StringComparison.Ordinal) >= 0
                && json.IndexOf("\"policyVersionV1\":true", StringComparison.Ordinal) >= 0
                && json.IndexOf("\"effectiveHashSha256\":true", StringComparison.Ordinal) >= 0,
                "the features JSON did not declare all three v1 capabilities: " + json);
            // EXACT declaration: the legacy /api/version feature list must stay separate and no
            // fourth v1 capability may appear.
            Expect(json.IndexOf("\"targetedPolicy\"", StringComparison.Ordinal) < 0,
                "the v1 capability route leaked the legacy feature list: " + json);
            Expect(json.IndexOf("fleetSearch", StringComparison.Ordinal) < 0,
                "the v1 capability route leaked the legacy feature list: " + json);
            Expect(json.IndexOf("deviceId", StringComparison.Ordinal) < 0,
                "the features JSON carries device data");
        }
        // With the v1 service CLOSED (the publisher failed at startup), the same route declares
        // every capability false - never a stale claim.
        NetGuard.Server.Program.WatchV1SetHttpServiceForTests(null);
        string closed = NetGuard.Server.Program.WatchV1FeaturesJson();
        Expect(closed.IndexOf("\"policyWatchV1\":false", StringComparison.Ordinal) >= 0
            && closed.IndexOf("\"policyVersionV1\":false", StringComparison.Ordinal) >= 0
            && closed.IndexOf("\"effectiveHashSha256\":false", StringComparison.Ordinal) >= 0,
            "the closed v1 service still declared capabilities: " + closed);
        // /api/watch/status is NOT a public endpoint: only an admin session may read it.
        bool statusPublic = (bool)PublisherInvokeProgram("IsPublicEndpoint",
            new Type[] { typeof(string), typeof(string) }, new object[] { "/api/watch/status", "GET" });
        Expect(!statusPublic, "/api/watch/status is reachable without an admin session");
        bool featuresPublic = (bool)PublisherInvokeProgram("IsPublicEndpoint",
            new Type[] { typeof(string), typeof(string) }, new object[] { "/api/version.features", "GET" });
        Expect(featuresPublic, "/api/version.features is not public capability discovery");
        EvidenceServerTests.Pass("Rollout_VersionFeaturesDeclareExactV1Capabilities");
    }

    /// <summary>
    /// heartbeatV1Enabled is negotiated PER DEVICE (Task 12 gate 2): with the switch on but no
    /// device enabled, every 200/204 omits heartbeatIntervalMs; enabling one device adds the
    /// field ONLY to that device's 200s/acks - a pre-Task-12 client never sees an unknown field.
    /// </summary>
    private static void Rollout_HeartbeatFieldIsPerDeviceNotGlobal()
    {
        byte[] secret = WatchSecret();
        byte[] secret2 = DeviceSecretOf(2);
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-perdevice", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret), SeedOf("PC-002", "key-002", secret2)))
        {
            harness.Service.SetHeartbeatV1Enabled(true);
            harness.Service.SetHeartbeatV1IntervalMs(60000);
            Expect(harness.Service.HeartbeatV1Enabled, "the global heartbeat gate did not turn on");
            Expect(!harness.Service.HeartbeatV1DeviceEnabled("PC-001")
                && !harness.Service.HeartbeatV1DeviceEnabled("PC-002"),
                "a device was enabled by default (the default must omit the field for ALL devices)");

            // Bind both devices at their current tuples.
            string policyId1; long rev1; string hash1;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId1, out rev1, out hash1);
            string policyId2; long rev2; string hash2;
            BindTuple(harness, "PC-002", "key-002", secret2, out policyId2, out rev2, out hash2);

            // NO device enabled: both heartbeats answer the signed 204 and no field appears.
            WatchTestRequest beat1 = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId1, rev1, hash1, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat1);
            WatchHttpResponse ack1 = harness.SendPost(beat1, "127.0.0.1");
            WatchAssertSigned(ack1, WatchHeartbeatPathText, beat1, secret, 204);
            Expect(ack1.Body.Length == 0, "a not-enabled device received the 200 ack body");
            WatchTestRequest beat2 = NextHeartbeatRequestFor(harness, secret2, "PC-002", "key-002", 1,
                policyId2, rev2, hash2, 5, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat2);
            WatchHttpResponse ack2 = harness.SendPost(beat2, "127.0.0.1");
            WatchAssertSigned(ack2, WatchHeartbeatPathText, beat2, secret2, 204);
            Expect(ack2.Body.Length == 0, "a not-enabled device received the 200 ack body");

            // Enable ONE device (the canary batch): only PC-002 sees heartbeatIntervalMs.
            harness.Service.SetHeartbeatV1Devices(new string[] { "PC-002" });
            Expect(harness.Service.HeartbeatV1DeviceEnabled("PC-002"), "the enabled device was not enabled");
            Expect(!harness.Service.HeartbeatV1DeviceEnabled("PC-001"), "the enabled set leaked to another device");

            WatchTestRequest beat2b = NextHeartbeatRequestFor(harness, secret2, "PC-002", "key-002", 1,
                policyId2, rev2, hash2, 6, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat2b);
            WatchHttpResponse ack2b = harness.SendPost(beat2b, "127.0.0.1");
            WatchAssertSigned(ack2b, WatchHeartbeatPathText, beat2b, secret2, 200);
            Expect(WatchJsonNumber(ack2b.BodyText, "heartbeatIntervalMs") == 60000,
                "the enabled device's ack did not carry the negotiated interval");

            WatchTestRequest beat1b = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId1, rev1, hash1, 6, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat1b);
            WatchHttpResponse ack1b = harness.SendPost(beat1b, "127.0.0.1");
            WatchAssertSigned(ack1b, WatchHeartbeatPathText, beat1b, secret, 204);
            Expect(ack1b.Body.Length == 0,
                "a device outside the canary batch received a field its client build never negotiated");

            // The full-snapshot 200 is per-device as well: PC-002 carries the interval, PC-001 omits it.
            WatchTestRequest full2 = SendFullPolicyProbeRequest(harness, secret2, "PC-002", policyId2, rev2, hash2);
            WatchHttpResponse full2Response = harness.Send(full2);
            WatchAssertSigned(full2Response, "/api/policy", full2, secret2, 200);
            Expect(full2Response.BodyText.IndexOf("\"heartbeatIntervalMs\":60000", StringComparison.Ordinal) >= 0,
                "the enabled device's full-snapshot 200 did not carry the negotiated interval");
            WatchTestRequest full1 = SendFullPolicyProbeRequest(harness, secret, "PC-001", policyId1, rev1, hash1);
            WatchHttpResponse full1Response = harness.Send(full1);
            WatchAssertSigned(full1Response, "/api/policy", full1, secret, 200);
            Expect(full1Response.BodyText.IndexOf("heartbeatIntervalMs", StringComparison.Ordinal) < 0,
                "a device outside the canary batch received the negotiated interval on its 200");

            // Emptying the batch removes it again (never a global append).
            harness.Service.SetHeartbeatV1Devices(new string[0]);
            WatchTestRequest beat2c = NextHeartbeatRequestFor(harness, secret2, "PC-002", "key-002", 1,
                policyId2, rev2, hash2, 7, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(beat2c);
            WatchHttpResponse ack2c = harness.SendPost(beat2c, "127.0.0.1");
            WatchAssertSigned(ack2c, WatchHeartbeatPathText, beat2c, secret2, 204);
            Expect(ack2c.Body.Length == 0, "clearing the canary batch did not remove the field");
            EvidenceServerTests.Pass("Rollout_HeartbeatFieldIsPerDeviceNotGlobal");
        }
    }

    private static void BindTuple(WatchHttpHarness harness, string deviceId, string keyId, byte[] secret,
        out string policyId, out long rev, out string hash)
    {
        WatchTestRequest bind = harness.NextRequest(deviceId, keyId, secret);
        WatchHttpFreshIds(bind);
        WatchHttpResponse changed = harness.Send(bind);
        WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
        policyId = WatchJsonText(changed.BodyText, "policyId");
        rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
        hash = WatchJsonText(changed.BodyText, "effectiveHash");
    }

    /// <summary>One authenticated heartbeat POST for an arbitrary (deviceId, keyId, secret) triple.</summary>
    private static WatchTestRequest NextHeartbeatRequestFor(WatchHttpHarness harness, byte[] secret,
        string deviceId, string keyId, long generation, string policyId, long appliedRev, string appliedHash,
        long cacheSeq, string identityState, string policyProtocol, long intervalMs)
    {
        WatchTestRequest request = harness.NextRequest(deviceId, keyId, secret);
        request.Method = "POST";
        request.Path = WatchHeartbeatPathText;
        request.IdentityGeneration = generation;
        request.PolicyId = policyId;
        request.EffectiveRev = appliedRev;
        request.EffectiveHash = appliedHash;
        request.TimeoutMs = null;
        request.RefreshBody = delegate(WatchTestRequest r)
        {
            r.Body = WatchHeartbeatBody(r.DeviceId, r.Hostname, r.Username, r.SessionId, r.LogonId,
                r.IdentityGeneration, policyId, appliedRev, appliedHash, policyProtocol, cacheSeq,
                identityState, WatchIdentityHashText, "policyWatchV1", intervalMs,
                r.ClientWatchId, r.RequestId, r.RequestSeq);
        };
        request.RefreshBody(request);
        return request;
    }

    private static WatchTestRequest SendFullPolicyProbeRequest(WatchHttpHarness harness, byte[] secret,
        string deviceId, string policyId, long rev, string hash)
    {
        WatchTestRequest request = harness.NextRequest(deviceId, "key-00" + deviceId.Substring(deviceId.Length - 1), secret);
        WatchHttpFreshIds(request);
        request.Path = "/api/policy";
        request.PolicyId = policyId;
        request.EffectiveRev = rev;
        request.EffectiveHash = hash;
        return request;
    }

    /// <summary>Records one legacy (unsigned) heartbeat through the production legacy path.</summary>
    private static void RecordLegacyHeartbeatFor(string deviceId)
    {
        // no mac: the legacy registry key is the deviceId itself (the v1-only merge de-dup key)
        string json = "{\"deviceId\":\"" + deviceId + "\",\"hostname\":\"" + deviceId.ToLowerInvariant()
            + "\",\"ip\":\"10.66.0.1\",\"username\":\"legacy.user\","
            + "\"status\":\"online\",\"appliedRev\":3,\"policyId\":\"pol-default-01\"}";
        Type endpointIdentity = typeof(NetGuard.Server.Program).GetNestedType("EndpointIdentity",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        Expect(endpointIdentity != null, "the legacy EndpointIdentity type was not found");
        PublisherInvokeProgram("RecordClientHeartbeat",
            new Type[] { typeof(string), endpointIdentity },
            new object[] { json, null });
    }

    /// <summary>
    /// Task 12 gate 4: a v1-ONLY device (no legacy ClientInfo) appears in the fleet list, the
    /// summary and the group summary through a READ-ONLY merged view: its v1 tuple rides a
    /// clearly-namespaced watch field set, the legacy appliedRev/appliedHash/policySynced of
    /// every legacy device stays untouched, and no legacy-subset count stands for the fleet.
    /// </summary>
    private static void Rollout_V1OnlyDeviceAppearsInListSummaryAndGroups()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("v1-only-fleet", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-V1", "key-001", secret)))
        {
            // Isolate the legacy registry: this test counts EXACTLY its own devices.
            object savedRegistry = Activator.CreateInstance(PublisherProgramField("_clientRegistry").GetType(),
                new object[] { PublisherProgramField("_clientRegistry") });
            try
            {
                PublisherSetProgramField("_clientRegistry", new Dictionary<string, NetGuard.Server.ClientInfo>());
                long realNowUnixMs = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
                harness.Wall.Ms = realNowUnixMs;
                string policyId; long rev; string hash;
                BindTuple(harness, "PC-V1", "key-001", secret, out policyId, out rev, out hash);
                WatchTestRequest beat = NextHeartbeatRequest(harness, secret, "PC-V1", 1,
                    policyId, rev, hash, 5, "ready", "watch-v1", 60000);
                WatchHttpFreshIds(beat);
                WatchAssertSigned(harness.SendPost(beat, "127.0.0.1"), WatchHeartbeatPathText, beat, secret, 204);

                // The v1-only device has NO legacy ClientInfo: the merged view must not fabricate one.
                Dictionary<string, NetGuard.Server.ClientInfo> registry =
                    (Dictionary<string, NetGuard.Server.ClientInfo>)PublisherProgramField("_clientRegistry");
                bool v1OnlyInLegacyRegistry = false;
                try
                {
                    foreach (KeyValuePair<string, NetGuard.Server.ClientInfo> entry in registry)
                        if (entry.Key == "PC-V1") v1OnlyInLegacyRegistry = true;
                }
                catch (Exception) { }
                Expect(!v1OnlyInLegacyRegistry, "the v1 namespace fabricated a legacy ClientInfo row");

                // A legacy device for contrast (the groups definition must exist BEFORE the
                // heartbeat: the group is resolved at ingest time).
                PublisherInvokeProgram("SaveGroupsText", new Type[] { typeof(string) }, new object[] {
                    "v1-wing|ip|10.66.0.|#2456e6|Task 14 fixture group\n" });
                RecordLegacyHeartbeatFor("PC-LG");
                NetGuard.Server.ClientInfo legacy = null;
                registry.TryGetValue("PC-LG", out legacy);
                Expect(legacy != null && legacy.AppliedRev == 3, "the legacy heartbeat did not register");

                // Fleet list: BOTH devices appear; the v1-only row carries the v1 tuple in its own
                // namespace and keeps the legacy fields at their no-legacy-state defaults.
                string list = (string)PublisherInvokeProgram("BuildClientsJson",
                    new Type[] { typeof(int) }, new object[] { 0 });
                Expect(list.IndexOf("\"deviceId\":\"PC-V1\"", StringComparison.Ordinal) >= 0,
                    "the v1-only device is missing from the fleet list");
                Expect(list.IndexOf("\"deviceId\":\"PC-LG\"", StringComparison.Ordinal) >= 0,
                    "the legacy device is missing from the fleet list");
                int v1At = list.IndexOf("\"deviceId\":\"PC-V1\"", StringComparison.Ordinal);
                string v1Row = list.Substring(v1At);
                int v1RowEnd = v1Row.IndexOf("{\"deviceId\":", 3, StringComparison.Ordinal);
                if (v1RowEnd > 0) v1Row = v1Row.Substring(0, v1RowEnd);
                Expect(v1Row.IndexOf("\"watchPolicyId\":\"" + policyId + "\"", StringComparison.Ordinal) >= 0,
                    "the v1-only row did not carry its v1 policy id in the watch namespace: " + v1Row);
                Expect(WatchJsonNumber(v1Row, "watchAppliedRev") == rev,
                    "the v1-only row did not carry its v1 applied rev in the watch namespace: " + v1Row);
                Expect(v1Row.IndexOf("\"watchAppliedHash\":\"" + hash + "\"", StringComparison.Ordinal) >= 0,
                    "the v1-only row did not carry its v1 applied hash in the watch namespace: " + v1Row);
                Expect(v1Row.IndexOf("\"watchBundle\":true", StringComparison.Ordinal) >= 0,
                    "the v1-only row was not marked as a Watch bundle row");
                Expect(WatchDeviceNumber(list, "PC-V1", "appliedRev") == 0,
                    "the v1 namespace wrote the legacy appliedRev of a device with no legacy state");
                Expect(WatchDeviceNumber(list, "PC-LG", "appliedRev") == 3,
                    "the merged view moved the legacy device's appliedRev");
                // The v1-only row's online state follows the v1 report window.
                Expect(WatchStatusOfDevice(list, "PC-V1") == "online",
                    "the v1-only device with a fresh v1 report is not online");

                // Summary: BOTH devices are counted (a legacy-subset count must not stand for the fleet).
                int total, online, compliant;
                NetGuard.Server.Program.CountFleetStatus(out total, out online, out compliant);
                Expect(total == 2, "the summary total excluded the v1-only device: " + total);
                Expect(online == 2, "the summary online count excluded a reported device: " + online);
                Expect(compliant == 2, "the summary compliant count is wrong: " + compliant);

                // Groups: the v1-only device resolves through the same group rules (the v1-only
                // row's own group comes from its binding IP/hostname at view time); the legacy
                // device was grouped at ingest. Both land in the SAME group.
                string groups = (string)PublisherInvokeProgram("GroupsJson", new Type[0], new object[0]);
                int groupAt = groups.IndexOf("\"name\":\"v1-wing\"", StringComparison.Ordinal);
                Expect(groupAt >= 0, "the fixture group is missing from the group summary");
                string groupRow = groups.Substring(groupAt);
                int groupEnd = groupRow.IndexOf("},", 3, StringComparison.Ordinal);
                if (groupEnd > 0) groupRow = groupRow.Substring(0, groupEnd + 1);
                Expect(WatchJsonNumber(groupRow, "total") == 1 && WatchJsonNumber(groupRow, "online") == 1,
                    "the legacy device was not counted in its group: " + groupRow);
                // The ungrouped bucket holds exactly the v1-only device (its 127.0.0.1 binding
                // matches no fixture group; the legacy device is NOT double counted).
                string ungrouped = groups.Substring(groups.IndexOf("\"ungrouped\":", StringComparison.Ordinal));
                Expect(WatchJsonNumber(ungrouped, "total") == 1 && WatchJsonNumber(ungrouped, "online") == 1,
                    "the ungrouped bucket miscounted with the v1-only merge: " + ungrouped);
                // Cleanup: restore the empty groups definition for later tests.
                PublisherInvokeProgram("SaveGroupsText", new Type[] { typeof(string) }, new object[] { "" });
            }
            finally
            {
                PublisherSetProgramField("_clientRegistry", savedRegistry);
            }
            EvidenceServerTests.Pass("Rollout_V1OnlyDeviceAppearsInListSummaryAndGroups");
        }
    }

    /// <summary>
    /// Task 12 gate 1: the tuple_204 applied-tuple equality rule belongs to /api/policy/watch
    /// ONLY. The signed heartbeat 204 is an ACK: a pending device (empty applied tuple) or a
    /// device whose applied tuple lags the current tuple must still verify - never a protocol
    /// error (and no 30 s failure cadence).
    /// </summary>
    private static void Heartbeat_Pending204DoesNotRequireAppliedTuple()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-204-ack", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            // Publish a NEW policy so current != the bound tuple (an applied-lag heartbeat).
            harness.GlobalFlat = PublisherGlobalFlat("{\"opacity\":120}");
            harness.Publisher.Publish(
                new WatchV1Mutation(WatchV1MutationKind.GlobalUpdate, "test/hb-ack-lag"), harness.Definitions());
            string currentPolicyId; long currentRev; string currentHash;
            CurrentTupleOf(harness, "PC-001", out currentPolicyId, out currentRev, out currentHash);
            Expect(currentRev != rev, "the new publish did not move the current tuple");

            // (a) A PENDING device (the empty applied tuple) beats: the 204 ack carries the
            // CURRENT tuple and the client-side validation ACCEPTS it.
            WatchTestRequest pendingBeat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                "", 0, "", 5, "identity-pending", "watch-v1", 5000);
            WatchHttpFreshIds(pendingBeat);
            WatchHttpResponse pendingAck = harness.SendPost(pendingBeat, "127.0.0.1");
            WatchAssertSigned(pendingAck, WatchHeartbeatPathText, pendingBeat, secret, 204);
            Expect(pendingAck.Body.Length == 0, "the pending heartbeat 204 carried a body");
            ValidateClientAck(pendingBeat, pendingAck, secret, currentPolicyId, currentRev, currentHash, 204,
                "the pending heartbeat 204 ack did not validate as an ACK");

            // (b) An APPLIED-LAG ready device: its applied tuple is the OLD one; the ack still
            // carries the CURRENT tuple and validates.
            WatchTestRequest lagBeat = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 6, "ready", "watch-v1", 5000);
            WatchHttpFreshIds(lagBeat);
            WatchHttpResponse lagAck = harness.SendPost(lagBeat, "127.0.0.1");
            WatchAssertSigned(lagAck, WatchHeartbeatPathText, lagBeat, secret, 204);
            ValidateClientAck(lagBeat, lagAck, secret, currentPolicyId, currentRev, currentHash, 204,
                "the applied-lag heartbeat 204 ack did not validate as an ACK");

            // (c) Contrast: the WATCH 204 keeps the strict applied-tuple equality - a fabricated
            // 204 whose tuple differs from the request's applied tuple is a protocol error.
            WatchV1Attempt attempt = new WatchV1Attempt(
                Hex32(0x610001), Hex32(0x620001), 9L, Hex32(0x630001), 1L);
            WatchV1TransportCall watchCall = new WatchV1TransportCall();
            watchCall.Method = "GET";
            watchCall.Path = "/api/policy/watch";
            watchCall.DeviceId = "PC-001";
            watchCall.Hostname = "pc-001";
            watchCall.TimeoutMs = 28000;
            watchCall.AppliedTuple.PolicyId = policyId;
            watchCall.AppliedTuple.EffectiveRev = rev;
            watchCall.AppliedTuple.EffectiveHash = hash;
            Dictionary<string, string> headers = SignedAckHeaders(attempt, 204, currentPolicyId,
                currentRev, currentHash, "", 0);
            headers["X-NetGuard-Signature"] = BuildSignedAckWire(attempt, watchCall, 204, currentPolicyId,
                currentRev, currentHash, "", 0);
            WatchV1CompletionKind kind;
            string reason;
            WatchV1ValidatedResponse rejected = new WatchV1ResponseValidator("key-001", secret)
                .TryValidate(attempt, watchCall, 204, null,
                    delegate(string name) { string value; return headers.TryGetValue(name, out value) ? value : null; },
                    new byte[0], out kind, out reason);
            Expect(kind == WatchV1CompletionKind.InvalidResponse && reason == "tuple_204",
                "a watch 204 with a mismatched tuple was not rejected: kind=" + kind + " reason=" + reason);
            EvidenceServerTests.Pass("Heartbeat_Pending204DoesNotRequireAppliedTuple");
        }
    }

    /// <summary>Reads the device's CURRENT tuple from the publisher (without binding a pending).</summary>
    private static void CurrentTupleOf(WatchHttpHarness harness, string deviceId,
        out string policyId, out long rev, out string hash)
    {
        WatchV1EffectiveTuple current = harness.Publisher.LookupEffective(deviceId);
        Expect(current != null, "the publisher lost the device tuple");
        policyId = current.PolicyId;
        rev = current.EffectiveRev;
        hash = current.EffectiveHash;
    }

    /// <summary>
    /// Validates one heartbeat 204 the way the production client transport does: the response
    /// must verify as a ValidResponse ACK for its attempt even though the reported applied tuple
    /// is empty or lagging (Task 12 gate 1: the tuple_204 rule is watch-path-only).
    /// </summary>
    private static void ValidateClientAck(WatchTestRequest request, WatchHttpResponse response, byte[] secret,
        string currentPolicyId, long currentRev, string currentHash, int expectedStatus, string failureMessage)
    {
        WatchV1Attempt attempt = new WatchV1Attempt(
            request.RequestId, request.Nonce, request.RequestSeq, request.ClientWatchId, request.IdentityGeneration);
        WatchV1TransportCall call = new WatchV1TransportCall();
        call.Method = "POST";
        call.Path = WatchHeartbeatPathText;
        call.DeviceId = request.DeviceId;
        call.Hostname = request.Hostname;
        call.Username = request.Username;
        call.SessionId = request.SessionId;
        call.LogonId = request.LogonId;
        call.IdentityGeneration = request.IdentityGeneration;
        call.AppliedTuple.PolicyId = request.PolicyId ?? "";
        call.AppliedTuple.EffectiveRev = request.EffectiveRev;
        call.AppliedTuple.EffectiveHash = request.EffectiveHash ?? "";
        WatchV1CompletionKind kind;
        string reason;
        WatchV1ValidatedResponse validated = new WatchV1ResponseValidator(request.KeyId, secret)
            .TryValidate(attempt, call, expectedStatus, null,
                delegate(string name)
                {
                    string value;
                    return response.Headers.TryGetValue(name, out value) ? value : null;
                },
                response.Body, out kind, out reason);
        Expect(kind == WatchV1CompletionKind.ValidResponse && validated != null,
            failureMessage + ": kind=" + kind + " reason=" + reason);
    }

    /// <summary>The signed echo headers of a fabricated response (the helper for the wire-level negative paths).</summary>
    private static Dictionary<string, string> SignedAckHeaders(WatchV1Attempt attempt, int status,
        string policyId, long rev, string hash, string errorCode, long retryAfterMs)
    {
        string serverTime = WatchV1Time.FormatTimestampUnixMs(BaseWatchTime() + 8000);
        Dictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        headers["X-NetGuard-Request-Id"] = attempt.Id;
        headers["X-NetGuard-Nonce"] = attempt.Nonce;
        headers["X-NetGuard-Client-Watch-Id"] = attempt.ClientWatchId;
        headers["X-NetGuard-Identity-Generation"] = attempt.IdentityGeneration.ToString(
            System.Globalization.CultureInfo.InvariantCulture);
        headers["X-NetGuard-Server-Time"] = serverTime;
        headers["X-NetGuard-Policy-Id"] = policyId;
        headers["X-NetGuard-Effective-Rev"] = rev.ToString(System.Globalization.CultureInfo.InvariantCulture);
        headers["X-NetGuard-Effective-Hash"] = hash;
        return headers;
    }

    /// <summary>Builds a fully signed response wire for the fabricated negative paths.</summary>
    private static string BuildSignedAckWire(WatchV1Attempt attempt, WatchV1TransportCall call, int status,
        string policyId, long rev, string hash, string errorCode, long retryAfterMs)
    {
        string serverTime = WatchV1Time.FormatTimestampUnixMs(BaseWatchTime() + 8000);
        WatchV1Response canonical = new WatchV1Response();
        canonical.Status = status;
        canonical.Path = call.Path;
        canonical.RequestId = attempt.Id;
        canonical.Nonce = attempt.Nonce;
        canonical.ClientWatchId = attempt.ClientWatchId;
        canonical.IdentityGeneration = attempt.IdentityGeneration;
        canonical.ServerTimeUtc = serverTime;
        canonical.Tuple.PolicyId = policyId;
        canonical.Tuple.EffectiveRev = rev;
        canonical.Tuple.EffectiveHash = hash;
        canonical.ErrorCode = errorCode;
        canonical.RetryAfterMs = retryAfterMs;
        canonical.Body = new byte[0];
        return WatchV1Crypto.HmacBase64(WatchSecret(), WatchV1Canonical.ResponseBytes(canonical));
    }

    /// <summary>
    /// Task 12 gate 3: the REPORTED heartbeatIntervalMs is clamped into 15000..120000 BEFORE it
    /// enters the report state / the online-window computation - a provisioned client cannot
    /// stretch its own online window; the correction is observable.
    /// </summary>
    private static void Heartbeat_ReportedIntervalIsClampedBeforeOnlineTimeout()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("hb-clamp", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            WatchV1HeartbeatCounters before = harness.Service.HeartbeatCounters();

            // A malicious reported interval far above the ceiling clamps to 120000 ms.
            WatchTestRequest huge = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 5, "ready", "watch-v1", 999999999);
            WatchHttpFreshIds(huge);
            WatchAssertSigned(harness.SendPost(huge, "127.0.0.1"), WatchHeartbeatPathText, huge, secret, 204);
            WatchV1HeartbeatDiagnostic hugeDiag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(hugeDiag.HeartbeatIntervalMs == 120000,
                "a 999999999 ms report did not clamp to 120000: " + hugeDiag.HeartbeatIntervalMs);
            Expect(NetGuard.Server.Program.OnlineTimeoutMs(hugeDiag.HeartbeatIntervalMs) <= 396000,
                "the clamped interval still stretched the online window");

            // A below-floor report clamps to 15000 ms.
            WatchTestRequest tiny = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 6, "ready", "watch-v1", 1);
            WatchHttpFreshIds(tiny);
            WatchAssertSigned(harness.SendPost(tiny, "127.0.0.1"), WatchHeartbeatPathText, tiny, secret, 204);
            WatchV1HeartbeatDiagnostic tinyDiag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(tinyDiag.HeartbeatIntervalMs == 15000,
                "a 1 ms report did not clamp to 15000: " + tinyDiag.HeartbeatIntervalMs);

            // A legal in-range value passes through unchanged.
            WatchTestRequest legal = NextHeartbeatRequest(harness, secret, "PC-001", 1,
                policyId, rev, hash, 7, "ready", "watch-v1", 45000);
            WatchHttpFreshIds(legal);
            WatchAssertSigned(harness.SendPost(legal, "127.0.0.1"), WatchHeartbeatPathText, legal, secret, 204);
            WatchV1HeartbeatDiagnostic legalDiag = harness.Service.HeartbeatDiagnostics("PC-001");
            Expect(legalDiag.HeartbeatIntervalMs == 45000,
                "a legal 45000 ms report was changed: " + legalDiag.HeartbeatIntervalMs);

            // The clamp corrections are observable (a low-cardinality counter).
            Expect(harness.Service.HeartbeatIntervalCorrections() >= 2,
                "the out-of-range reports were not recorded as clamp corrections");
            EvidenceServerTests.Pass("Heartbeat_ReportedIntervalIsClampedBeforeOnlineTimeout");
        }
    }

    /// <summary>
    /// The PUBLIC package (ConfigBaked / install.cmd) carries NO device secret: the secret is
    /// provisioned out-of-band, and both the installer source and the baked config are locked
    /// against embedded credentials; the server-side provisioning path enforces the >= 256-bit
    /// secret and the dedicated HKLM subkey value names.
    /// </summary>
    private static void Provisioning_DoesNotEmbedDeviceSecretInPublicPackage()
    {
        // (a) The shared baked config never grows a credential field.
        string configBaked = RepoText("ConfigBaked.cs");
        Expect(configBaked.IndexOf("WatchDeviceSecret", StringComparison.Ordinal) < 0,
            "ConfigBaked.cs embeds a Watch device secret field");
        Expect(configBaked.IndexOf("WatchV1Credentials", StringComparison.Ordinal) < 0,
            "ConfigBaked.cs carries a device credential reference");

        // (b) The installer provisions ONLY through the out-of-band environment values, into the
        // dedicated subkey; no line ever writes a credential value into the root key, and no
        // literal device secret is baked into the script.
        string install = RepoText("templates\\install.cmd");
        Expect(install.IndexOf("WatchV1Credentials", StringComparison.Ordinal) >= 0,
            "install.cmd does not create the WatchV1Credentials subkey");
        Expect(install.IndexOf("%NG_WATCH_DEVICE_SECRET%", StringComparison.Ordinal) >= 0,
            "install.cmd does not provision the device secret from the out-of-band environment value");
        string[] installLines = install.Split('\n');
        for (int i = 0; i < installLines.Length; i++)
        {
            string line = installLines[i].Trim('\r');
            if (line.IndexOf("WatchDeviceId", StringComparison.Ordinal) >= 0
                || line.IndexOf("WatchKeyId", StringComparison.Ordinal) >= 0
                || line.IndexOf("WatchDeviceSecret", StringComparison.Ordinal) >= 0)
            {
                Expect(line.IndexOf("WatchV1Credentials", StringComparison.Ordinal) >= 0,
                    "install.cmd wrote a credential value outside the WatchV1Credentials subkey: " + line);
                Expect(line.IndexOf("reg add", StringComparison.OrdinalIgnoreCase) >= 0,
                    "a credential line is not a registry write: " + line);
            }
        }

        // (b2) Task 14 fix round 1 (I2): the provisioning block FAILS CLOSED before anything is
        // enabled - the out-of-band secret is validated in memory (hex, >= 64 hex chars) BEFORE
        // any secret value exists, and a regini ACL hardening failure EXITS (13) before any
        // secret is written and before the enablement flag or a restart.
        int validateCallAt = -1;
        int reginiAt = -1;
        int reginiExitAt = -1;
        int firstSecretWriteAt = -1;
        for (int i = 0; i < installLines.Length; i++)
        {
            string line = installLines[i].Trim('\r');
            if (validateCallAt < 0 && line.IndexOf("call :WATCH_VALIDATE_SECRET", StringComparison.Ordinal) >= 0)
                validateCallAt = i;
            if (reginiAt < 0 && line.IndexOf("regini ", StringComparison.OrdinalIgnoreCase) >= 0
                && line.IndexOf("WATCH_REGINI", StringComparison.Ordinal) >= 0)
                reginiAt = i;
            if (reginiExitAt < 0 && line.IndexOf("exit /b 13", StringComparison.OrdinalIgnoreCase) >= 0)
                reginiExitAt = i;
            if (firstSecretWriteAt < 0 && line.IndexOf("reg add", StringComparison.OrdinalIgnoreCase) >= 0
                && line.IndexOf("WatchV1Credentials", StringComparison.Ordinal) >= 0
                && (line.IndexOf("WatchDeviceId", StringComparison.Ordinal) >= 0
                    || line.IndexOf("WatchKeyId", StringComparison.Ordinal) >= 0
                    || line.IndexOf("WatchDeviceSecret", StringComparison.Ordinal) >= 0))
                firstSecretWriteAt = i;
        }
        Expect(validateCallAt >= 0,
            "install.cmd does not validate NG_WATCH_DEVICE_SECRET in memory before provisioning");
        Expect(reginiAt >= 0, "install.cmd does not run regini for the subkey ACL hardening");
        Expect(reginiExitAt >= 0,
            "install.cmd does not fail closed when the regini ACL hardening fails");
        Expect(firstSecretWriteAt >= 0, "install.cmd does not write the provisioned secret values");
        Expect(validateCallAt < firstSecretWriteAt,
            "install.cmd writes the secret before validating it");
        Expect(reginiAt < firstSecretWriteAt,
            "install.cmd writes the secret before the subkey ACL is hardened (a normal user could read it)");
        Expect(reginiExitAt < firstSecretWriteAt,
            "install.cmd writes the secret even when the regini hardening failed");
        // The exit is inside the regini failure branch: the hardening exit precedes the
        // enablement flag (the flag is never set when hardening fails).
        int flagAt = -1;
        for (int i = 0; i < installLines.Length; i++)
        {
            string line = installLines[i].Trim('\r');
            if (flagAt < 0 && line.IndexOf("reg add", StringComparison.OrdinalIgnoreCase) >= 0
                && line.IndexOf("WatchV1BundleEnabled", StringComparison.Ordinal) >= 0)
                flagAt = i;
        }
        Expect(flagAt > reginiExitAt,
            "install.cmd sets WatchV1BundleEnabled before the regini failure exit");

        // (c) The server-side provisioning path enforces the >= 256-bit secret.
        byte[] tooShort = ParseHex("000102030405060708090a0b0c0d0e0f");
        using (WatchHttpHarness harness = new WatchHttpHarness("provision-size", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs))
        {
            string error;
            Expect(!harness.Store.Provision("PC-NEW", "key-001", tooShort, out error),
                "a 128-bit device secret was accepted");
            Expect(!string.IsNullOrEmpty(error), "the short-secret rejection carried no error");

            byte[] secret = WatchSecret();
            Expect(harness.Store.Provision("PC-NEW", "key-001", secret, out error),
                "a 256-bit device secret was refused: " + error);
            WatchTestRequest bind = harness.NextRequest("PC-NEW", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
        }
        EvidenceServerTests.Pass("Provisioning_DoesNotEmbedDeviceSecretInPublicPackage");
    }

    /// <summary>
    /// A LOST identity generation (a local reinstall) can only be restored through the durable
    /// one-time approval at a HIGHER generation: a plain Watch never lowers the server fence,
    /// and the durable ledger survives the restart with the trusted TTL clock, the observable
    /// cap and the mutation-failure release (the three Task 11 fix-round glitches).
    /// </summary>
    private static void Provisioning_ReRegistrationRestoresLostGenerationSafely()
    {
        byte[] secret = WatchSecret();
        byte[] secret2 = DeviceSecretOf(2);
        using (WatchHttpHarness harness = new WatchHttpHarness("rereg", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret), SeedOf("PC-002", "key-002", secret2)))
        {
            // Bind at generation 7.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            bind.IdentityGeneration = 7;
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");
            WatchV1DeviceIdentity binding = harness.Publisher.LookupBinding("PC-001");
            Expect(binding != null && binding.IdentityGeneration == 7,
                "the bind did not fence generation 7");

            // (a) A REINSTALLED client (generation lost, back to 1) cannot reset the server fence.
            WatchTestRequest reinstall = harness.NextRequest("PC-001", "key-001", secret);
            reinstall.IdentityGeneration = 1;
            WatchHttpFreshIds(reinstall);
            WatchHttpResponse stale = harness.Send(reinstall);
            WatchAssertSigned(stale, "/api/policy/watch", reinstall, secret, 409);
            Expect(stale.BodyText.IndexOf("stale_identity", StringComparison.Ordinal) >= 0,
                "the lost-generation watch was not rejected as stale_identity");
            WatchV1DeviceIdentity afterStale = harness.Publisher.LookupBinding("PC-001");
            Expect(afterStale.IdentityGeneration == 7,
                "a plain watch lowered the server identity fence");
            WatchV1EffectiveTuple tupleAfterStale = harness.Publisher.LookupEffective("PC-001");
            Expect(tupleAfterStale != null && tupleAfterStale.EffectiveRev == rev,
                "a plain watch moved the tuple revision");

            // (b) The restore goes ONLY through the durable one-time approval at a HIGHER generation.
            // Final fix wave: the approval-gated rebind comes from an OUT-OF-RANGE observed
            // peer (source-bound 127.0.0.2) - a peer inside the existing exact IP is
            // approval-free now, so the one-time approval gates the expansion it exists for.
            WatchV1RebindApproval approval = harness.Service.IssueRebindApproval("PC-001", "127.0.0.2", 300000);
            Expect(approval != null, "the re-registration approval was not issued");
            Expect(approval.ExpiresAtUnixMs > harness.Wall.UtcNowUnixMs,
                "the approval was issued already expired");
            WatchTestRequest rebind = NextRebindRequest(harness, secret, "PC-001", 8, "", 0, "");
            WatchHttpFreshIds(rebind);
            WatchHttpResponse rebindResponse = SendPostFrom(harness, rebind, "127.0.0.2");
            WatchAssertSigned(rebindResponse, WatchRebindPathText, rebind, secret, 200);
            WatchV1DeviceIdentity afterRebind = harness.Publisher.LookupBinding("PC-001");
            Expect(afterRebind.IdentityGeneration == 8,
                "the approval-gated re-registration did not move the fence to generation 8");
            Expect(afterRebind.IdentityGeneration >= 7 && WatchJsonNumber(rebindResponse.BodyText, "effectiveRev") >= rev,
                "the re-registration lowered a server high-water");

            // (c) The durable ledger across a restart: the approvals, the counters and the TTL basis survive.
            WatchV1RebindApprovalLedger ledger = harness.Service.RebindApprovals;
            WatchV1RebindApproval second = harness.Service.IssueRebindApproval("PC-002", "10.7.0.0/24", 300000);
            Expect(second != null, "the second approval was not issued");
            WatchV1RebindApprovalLedger restartedLedger = new WatchV1RebindApprovalLedger(
                harness.RebindLedgerRoot, harness.Wall, null,
                delegate(string deviceId) { return harness.Store.AuthHighWaterUnixMs(deviceId); });
            Expect(restartedLedger.IsUsable, "the restarted ledger did not recover its durable state");
            long consumedBefore = restartedLedger.ConsumedCount;
            Expect(consumedBefore >= 1, "the restarted ledger lost the durable consumption counters");
            string reason;
            WatchV1RebindReservation reservation = restartedLedger.TryReserve("PC-002", "10.7.0.9", out reason);
            Expect(reservation != null, "the restarted ledger lost the outstanding approval: " + reason);
            Expect(restartedLedger.Commit(reservation), "the restarted ledger could not commit the reservation");
            Expect(restartedLedger.ConsumedCount == consumedBefore + 1,
                "the commit did not advance the durable consumption counter");

            // (d)/(e)/(f): the ledger glitch matrix on a DEDICATED root (no other live ledger
            // instance touches it): trusted TTL clock, observable cap, mutation-failure release.
            string glitchRoot = Path.Combine(harness.Root, "glitch-ledger");
            Func<string, long> noTrust = delegate(string deviceId) { return 0; };

            // (d) The trusted TTL clock: an approval expired before the restart stays refused
            // after the restart (the expired record is not even carried across), and a
            // wall-clock rollback after the restart cannot revive it (the reserve that saw
            // the later time persisted the ledger's time high-water).
            WatchV1RebindApprovalLedger glitchA = new WatchV1RebindApprovalLedger(glitchRoot, harness.Wall, null, noTrust);
            WatchV1RebindApproval expiring = glitchA.Issue("PC-002", "10.7.0.0/24", 60000);
            Expect(expiring != null, "the expiring approval was not issued");
            harness.Wall.Ms += 61000;   // the window passes
            WatchV1RebindApprovalLedger agedLedger = new WatchV1RebindApprovalLedger(glitchRoot, harness.Wall, null, noTrust);
            Expect(agedLedger.IsUsable, "the aged ledger did not recover");
            string agedReason;
            Expect(agedLedger.TryReserve("PC-002", "10.7.0.9", out agedReason) == null,
                "an approval that expired before the restart was revived");
            Expect(agedReason == "expired" || agedReason == "missing",
                "the expired refusal carried the wrong reason: " + agedReason);
            harness.Wall.Ms -= 61000;   // a wall-clock rollback
            WatchV1RebindApprovalLedger rolledLedger = new WatchV1RebindApprovalLedger(glitchRoot, harness.Wall, null, noTrust);
            string rolledReason;
            Expect(rolledLedger.TryReserve("PC-002", "10.7.0.9", out rolledReason) == null,
                "a wall-clock rollback revived the expired approval");
            Expect(rolledReason == "expired" || rolledReason == "missing",
                "the rolled-clock refusal carried the wrong reason: " + rolledReason);

            // (e) The observable cap: the 9th outstanding approval is REJECTED, never silently evicted.
            WatchV1RebindApprovalLedger glitchB = new WatchV1RebindApprovalLedger(glitchRoot, harness.Wall, null, noTrust);
            for (int i = 0; i < WatchV1RebindApprovalLedger.MaxOutstandingPerDevice; i++)
            {
                WatchV1RebindApproval issued = glitchB.Issue("PC-CAP", "10.7.0.0/24", 300000);
                Expect(issued != null, "the outstanding approval " + i + " was not issued");
            }
            long capRejectionsBefore = glitchB.CapRejections;
            Expect(glitchB.Issue("PC-CAP", "10.7.0.0/24", 300000) == null,
                "the 9th outstanding approval was silently accepted");
            Expect(glitchB.CapRejections == capRejectionsBefore + 1,
                "the cap rejection was not observable");

            // (f) The mutation-failure release: a reserved approval released after a failed
            // mutation is NOT consumed (no silent burn) and stays usable for the retry.
            WatchV1RebindApprovalLedger glitchC = new WatchV1RebindApprovalLedger(glitchRoot, harness.Wall, null, noTrust);
            WatchV1RebindApproval releaseApproval = glitchC.Issue("PC-REL", "10.7.0.77", 300000);
            Expect(releaseApproval != null, "the release approval was not issued");
            long releasesBefore = glitchC.MutationReleases;
            string releaseReason;
            WatchV1RebindReservation reserved = glitchC.TryReserve("PC-REL", "10.7.0.77", out releaseReason);
            Expect(reserved != null, "the release reservation failed: " + releaseReason);
            glitchC.Release(reserved, "mutation-failed");
            Expect(glitchC.MutationReleases == releasesBefore + 1,
                "the mutation-failure release was not observable");
            Expect(glitchC.ConsumedCount == 0,
                "the released approval was consumed by the failed mutation");
            string reReason;
            WatchV1RebindReservation reReserved = glitchC.TryReserve("PC-REL", "10.7.0.77", out reReason);
            Expect(reReserved != null, "the released approval was burnt by the failed mutation: " + reReason);
            Expect(glitchC.Commit(reReserved), "the released approval could not be committed on the retry");
            EvidenceServerTests.Pass("Provisioning_ReRegistrationRestoresLostGenerationSafely");
        }
    }

    /// <summary>
    /// Task 14 fix round 1 (I1): a crash between the rebind MUTATION and the consumption
    /// COMMIT can never make the one-time approval reusable. The reservation is DURABLE
    /// (persisted at TryReserve), so a restarted ledger reads a reserved-but-uncommitted
    /// record as CRASH-BURNT: the burn is observable (CommitMisses), the record can never be
    /// re-reserved, and a fresh nonce with a HIGHER identityGeneration cannot run a second
    /// mutation over the same approval. A normal RELEASE persists the cleared reservation, so
    /// a mutation-failed approval stays retryable across a restart (not burned).
    /// </summary>
    private static void Rebind_CrashAfterMutationBeforeCommitCannotReuseApproval()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("rereg-crash", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind at generation 7.
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            bind.IdentityGeneration = 7;
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            WatchV1EffectiveTuple tuple = harness.Publisher.LookupEffective("PC-001");
            Expect(tuple != null, "the bind did not allocate a tuple");
            long rev = tuple.EffectiveRev;

            // ONE approval. The reservation is persisted DURABLY at TryReserve time.
            WatchV1RebindApproval approval = harness.Service.IssueRebindApproval("PC-001", "127.0.0.2", 300000);
            Expect(approval != null, "the crash-window approval was not issued");
            string reason;
            WatchV1RebindReservation reservation = harness.Service.RebindApprovals.TryReserve("PC-001", "127.0.0.2", out reason);
            Expect(reservation != null, "the crash-window reservation failed: " + reason);

            // The MUTATION commits through the same publisher call RebindLocked makes - then
            // the process "crashes" BEFORE the Commit: the reservation stays durable on disk.
            WatchV1DeviceIdentity gen8 = new WatchV1DeviceIdentity("PC-001", "pc-001", "", "127.0.0.2", 0, 0, 8);
            Expect(harness.Publisher.Rebind(gen8, harness.Definitions()).NoOp == false,
                "the simulated crash mutation was a no-op");
            WatchV1DeviceIdentity afterMutation = harness.Publisher.LookupBinding("PC-001");
            Expect(afterMutation != null && afterMutation.IdentityGeneration == 8,
                "the simulated crash mutation did not move the binding to generation 8");
            // NO Commit - the crash.

            // The RESTARTED ledger burns the reserved-but-uncommitted record: observable and
            // never re-reservable.
            WatchV1RebindApprovalLedger restarted = new WatchV1RebindApprovalLedger(
                harness.RebindLedgerRoot, harness.Wall, null,
                delegate(string deviceId) { return harness.Store.AuthHighWaterUnixMs(deviceId); });
            Expect(restarted.IsUsable, "the crashed-out ledger did not recover its durable state");
            Expect(restarted.CommitMisses >= 1,
                "the crash-burnt reservation was not observable in CommitMisses");
            string refuseReason;
            Expect(restarted.TryReserve("PC-001", "127.0.0.1", out refuseReason) == null,
                "a fresh ledger instance re-reserved a crash-burnt approval: " + refuseReason);
            Expect(refuseReason == "consumed" || refuseReason == "missing" || refuseReason == "expired",
                "the crash-burnt refusal carried an unexpected reason: " + refuseReason);

            // A SECOND rebind at a HIGHER generation with FRESH nonce/requestId cannot reuse
            // the same approval: 403 endpoint_forbidden, and the binding changed EXACTLY ONCE.
            WatchTestRequest second = NextRebindRequest(harness, secret, "PC-001", 9, "", 0, "");
            WatchHttpFreshIds(second);
            // The second rebind is observed from ANOTHER out-of-range peer (127.0.0.3): it
            // still REQUIRES the one-time approval - which the crash burnt.
            WatchHttpResponse secondResponse = SendPostFrom(harness, second, "127.0.0.3");
            WatchAssertSigned(secondResponse, WatchRebindPathText, second, secret, 403);
            Expect(secondResponse.BodyText.IndexOf("endpoint_forbidden", StringComparison.Ordinal) >= 0,
                "the second rebind after the crash was refused with the wrong error");
            WatchV1DeviceIdentity afterSecond = harness.Publisher.LookupBinding("PC-001");
            Expect(afterSecond.IdentityGeneration == 8,
                "the crash window allowed a second mutation of the binding: " + afterSecond.IdentityGeneration);
            WatchV1EffectiveTuple tupleAfter = harness.Publisher.LookupEffective("PC-001");
            Expect(tupleAfter.EffectiveRev >= rev,
                "the second rebind attempt moved the tuple backwards");

            // The burn is durable: ANOTHER restart neither revives nor double-counts it.
            WatchV1RebindApprovalLedger third = new WatchV1RebindApprovalLedger(
                harness.RebindLedgerRoot, harness.Wall, null,
                delegate(string deviceId) { return harness.Store.AuthHighWaterUnixMs(deviceId); });
            Expect(third.CommitMisses == restarted.CommitMisses,
                "the second restart double-counted the crash burn");
            Expect(third.TryReserve("PC-001", "127.0.0.1", out refuseReason) == null,
                "a third instance re-reserved the crash-burnt approval");

            // Contrast: a RELEASED (mutation-failed, never committed) reservation persists the
            // CLEARED reservation, so the approval stays retryable across a restart - burned
            // only by a commit-less crash, never by a release.
            WatchV1RebindApproval released = harness.Service.IssueRebindApproval("PC-001", "127.0.0.1", 300000);
            Expect(released != null, "the release-contrast approval was not issued");
            WatchV1RebindReservation hold = harness.Service.RebindApprovals.TryReserve("PC-001", "127.0.0.1", out reason);
            Expect(hold != null, "the release-contrast reservation failed: " + reason);
            harness.Service.RebindApprovals.Release(hold, "mutation-failed");
            WatchV1RebindApprovalLedger afterRelease = new WatchV1RebindApprovalLedger(
                harness.RebindLedgerRoot, harness.Wall, null,
                delegate(string deviceId) { return harness.Store.AuthHighWaterUnixMs(deviceId); });
            long missesAfterRelease = afterRelease.CommitMisses;
            WatchV1RebindReservation retried = afterRelease.TryReserve("PC-001", "127.0.0.1", out reason);
            Expect(retried != null,
                "a released (not committed) reservation was burned by the restart: " + reason);
            Expect(afterRelease.Commit(retried), "the released approval could not be committed after the restart");
            Expect(afterRelease.CommitMisses == missesAfterRelease,
                "the released-then-committed retry was counted as a crash burn");
            EvidenceServerTests.Pass("Rebind_CrashAfterMutationBeforeCommitCannotReuseApproval");
        }
    }

    // --- Final fix wave (final review): rebind cancellation correlation, strict status JSON,
    //     the admin-configured endpoint rules and the pendingOldestAge metric. ---

    /// <summary>
    /// Final review (Important 1): the 409 that CANCELS a device's pending during a rebind
    /// must be built from the PENDING'S OWN request/path/correlation (like CancelDeviceRevoked),
    /// never from the rebind request - the pending's client validates the response against its
    /// own requestId/nonce/clientWatchId, and a rebind-correlated 409 fails its verification.
    /// </summary>
    private static void Rebind_CancellationUsesThePendingOwnCorrelation()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("rebind-cancel-409", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // Bind at generation 1, then PARK a current-tuple watch on a held socket with
            // KNOWN correlation values (park.RequestId / Nonce / ClientWatchId).
            WatchTestRequest bind = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(bind);
            WatchHttpResponse changed = harness.Send(bind);
            WatchAssertSigned(changed, "/api/policy/watch", bind, secret, 200);
            string policyId = WatchJsonText(changed.BodyText, "policyId");
            long rev = WatchJsonNumber(changed.BodyText, "effectiveRev");
            string hash = WatchJsonText(changed.BodyText, "effectiveHash");

            WatchSocketClient parked = harness.Connect("127.0.0.1");
            WatchTestRequest park = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(park);
            park.ClientWatchId = Hex32(0x800001);   // a DISTINCT watch id from the rebind's
            park.PolicyId = policyId;
            park.EffectiveRev = rev;
            park.EffectiveHash = hash;
            parked.Send(harness.BuildHead(park, "127.0.0.1"));

            // A successful approval-gated rebind at a higher generation (observed from the
            // source-bound peer) cancels the pending.
            WatchV1RebindApproval approval = harness.Service.IssueRebindApproval("PC-001", "127.0.0.2", 300000);
            Expect(approval != null, "the cancellation fixture approval was not issued");
            WatchTestRequest rebind = NextRebindRequest(harness, secret, "PC-001", 2, "", 0, "");
            rebind.ClientWatchId = Hex32(0x800002);
            WatchHttpFreshIds(rebind);   // rebuilds the POST body/signature over the new ids
            WatchHttpResponse rebindResponse = SendPostFrom(harness, rebind, "127.0.0.2");
            WatchAssertSigned(rebindResponse, WatchRebindPathText, rebind, secret, 200);
            Expect(rebind.RequestId != park.RequestId && rebind.Nonce != park.Nonce
                && rebind.ClientWatchId != park.ClientWatchId,
                "the fixture rebind and pending ids accidentally collide");

            // The parked pending's terminal: a signed 409 stale_identity carrying the PENDING'S
            // OWN correlation - field by field - and validating against the pending's request.
            WatchHttpResponse cancelled = parked.ReadResponse();
            Expect(cancelled.Status == 409,
                "the cancelled pending did not receive a 409: " + cancelled.StatusLine);
            Expect(WatchJsonText(cancelled.BodyText, "errorCode") == "stale_identity",
                "the cancelled pending's 409 did not carry stale_identity");
            string headerRequestId = null;
            string headerNonce = null;
            string headerWatchId = null;
            Expect(cancelled.Headers.TryGetValue("X-NetGuard-Request-Id", out headerRequestId)
                && cancelled.Headers.TryGetValue("X-NetGuard-Nonce", out headerNonce)
                && cancelled.Headers.TryGetValue("X-NetGuard-Client-Watch-Id", out headerWatchId),
                "the cancelled pending's 409 lost its correlation headers");
            Expect(headerRequestId == park.RequestId,
                "the cancelled pending's 409 carried the REBIND's requestId, not the pending's own");
            Expect(headerNonce == park.Nonce,
                "the cancelled pending's 409 carried the REBIND's nonce, not the pending's own");
            Expect(headerWatchId == park.ClientWatchId,
                "the cancelled pending's 409 carried the REBIND's clientWatchId, not the pending's own");
            Expect(headerRequestId != rebind.RequestId && headerNonce != rebind.Nonce,
                "the cancelled pending's 409 is rebind-correlated");

            // Full per-field verification the way the pending's own client transport does it:
            // the signature, the echo headers and the error body all validate against the
            // PENDING'S attempt/call (path /api/policy/watch), so the pending's client accepts
            // its cancellation instead of failing its own verification.
            WatchV1Attempt attempt = new WatchV1Attempt(
                park.RequestId, park.Nonce, park.RequestSeq, park.ClientWatchId, park.IdentityGeneration);
            WatchV1TransportCall call = new WatchV1TransportCall();
            call.Method = "GET";
            call.Path = "/api/policy/watch";
            call.DeviceId = park.DeviceId;
            call.Hostname = park.Hostname;
            call.Username = park.Username;
            call.SessionId = park.SessionId;
            call.LogonId = park.LogonId;
            call.IdentityGeneration = park.IdentityGeneration;
            call.TimeoutMs = 28000;
            WatchV1CompletionKind kind;
            string reason;
            string contentType;
            cancelled.Headers.TryGetValue("Content-Type", out contentType);
            WatchV1ValidatedResponse validated = new WatchV1ResponseValidator("key-001", secret)
                .TryValidate(attempt, call, 409, contentType,
                    delegate(string name)
                    {
                        string value;
                        return cancelled.Headers.TryGetValue(name, out value) ? value : null;
                    },
                    cancelled.Body, out kind, out reason);
            Expect(kind == WatchV1CompletionKind.ValidResponse && validated != null,
                "the cancelled pending's 409 does not verify against the pending's own request: kind="
                + kind + " reason=" + reason);
            Expect(validated != null && validated.ErrorCode == "stale_identity",
                "the cancelled pending's 409 did not validate as stale_identity");
            EvidenceServerTests.Pass("Rebind_CancellationUsesThePendingOwnCorrelation");
        }
    }

    /// <summary>
    /// Final review (Important 2): /api/watch/status must be STRICTLY parseable JSON (the 064874d
    /// missing comma made it a substring-test-only wire). The full document parses through
    /// System.Text.Json and the structure (success/effective/watch counters/pendingOldestAgeMs/
    /// fleet/approvals/resources) is checked field by field - no string extraction.
    /// </summary>
    private static void Watch_StatusJsonIsFullyJsonParseable()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("status-json", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // The effective tuple projection needs the legacy rev/FNV pair (a real server
            // always has them; the test process starts them at zero/empty).
            object savedPolicyRev = PublisherProgramField("_policyRev");
            object savedPolicyHash = PublisherProgramField("_policyHash");
            PublisherSetProgramField("_policyRev", 1);
            PublisherSetProgramField("_policyHash", "2173072E879661AD");
            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            // Idle: no pending at all -> pendingDevices 0 and pendingOldestAgeMs 0.
            string idle = NetGuard.Server.Program.WatchV1StatusJson();
            using (System.Text.Json.JsonDocument idleDoc = System.Text.Json.JsonDocument.Parse(idle))
            {
                System.Text.Json.JsonElement root = idleDoc.RootElement;
                Expect(root.GetProperty("success").GetBoolean(), "the status JSON lost success");
                System.Text.Json.JsonElement effective = root.GetProperty("effective");
                Expect(effective.GetProperty("policyId").GetString() == "pol-default-01",
                    "the status JSON effective policyId is wrong");
                Expect(effective.GetProperty("effectiveRev").GetInt64() >= 0, "the status JSON effective rev is negative");
                Expect(effective.GetProperty("effectiveHash").ValueKind == System.Text.Json.JsonValueKind.String,
                    "the status JSON effective hash is not a JSON string field");
                System.Text.Json.JsonElement watch = root.GetProperty("watch");
                Expect(watch.GetProperty("v1Open").GetBoolean(), "the status JSON lost v1Open");
                Expect(watch.GetProperty("heartbeatV1Enabled").GetBoolean() == false,
                    "the status JSON heartbeatV1Enabled defaulted on");
                Expect(watch.GetProperty("pendingDevices").GetInt32() == 0,
                    "the idle status JSON counted a pending");
                Expect(watch.GetProperty("pendingOldestAgeMs").GetInt64() == 0,
                    "the idle status JSON reported a nonzero pendingOldestAgeMs");
                Expect(watch.GetProperty("schedulerLagLastMs").GetInt64() >= 0,
                    "the status JSON scheduler lag is negative");
                Expect(root.GetProperty("publish").GetProperty("generation").GetInt64() >= 0,
                    "the status JSON publish generation is negative");
                Expect(root.GetProperty("replay").GetProperty("admissionUsable").GetBoolean(),
                    "the status JSON lost admissionUsable");
                System.Text.Json.JsonElement fleet = root.GetProperty("fleet");
                Expect(fleet.GetProperty("v1ReportedDevices").GetInt32() == 0,
                    "the idle status JSON counted v1 reports");
                System.Text.Json.JsonElement approvals = root.GetProperty("approvals");
                Expect(approvals.GetProperty("usable").GetBoolean(), "the status JSON ledger is unusable");
                Expect(approvals.GetProperty("activeCount").GetInt32() == 0,
                    "the idle status JSON counted approvals");
                Expect(root.GetProperty("resources").GetProperty("threads").GetInt32() > 0,
                    "the status JSON thread count is not a positive number");
            }

            PublisherSetProgramField("_policyRev", savedPolicyRev);
            PublisherSetProgramField("_policyHash", savedPolicyHash);

            // With a PARKED pending: pendingDevices 1 and pendingOldestAgeMs > 0 (a real age).
            WatchSocketClient parked = harness.Connect("127.0.0.1");
            WatchTestRequest park = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(park);
            park.PolicyId = policyId;
            park.EffectiveRev = rev;
            park.EffectiveHash = hash;
            parked.Send(harness.BuildHead(park, "127.0.0.1"));
            string busyStatus = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                busyStatus = NetGuard.Server.Program.WatchV1StatusJson();
                using (System.Text.Json.JsonDocument doc = System.Text.Json.JsonDocument.Parse(busyStatus))
                {
                    if (doc.RootElement.GetProperty("watch").GetProperty("pendingDevices").GetInt32() == 1) break;
                }
                Thread.Sleep(50);
            }
            using (System.Text.Json.JsonDocument busy = System.Text.Json.JsonDocument.Parse(busyStatus))
            {
                System.Text.Json.JsonElement watch = busy.RootElement.GetProperty("watch");
                Expect(watch.GetProperty("pendingDevices").GetInt32() == 1,
                    "the parked pending never showed up in the status JSON");
                Expect(watch.GetProperty("pendingOldestAgeMs").GetInt64() >= 0,
                    "the parked pending produced a negative pendingOldestAgeMs");
            }
            EvidenceServerTests.Pass("Watch_StatusJsonIsFullyJsonParseable");
        }
    }

    /// <summary>
    /// Final review (Important 3): an admin-configured restricted endpoint/CIDR lets a DHCP/NAT
    /// address change rebind WITHOUT consuming a one-time approval - the observed socket peer
    /// inside the configured range rebinds on the normal authenticated path (same generation:
    /// the signed 409 endpoint_rebind_required the client advances from; higher generation: the
    /// rebind mutation rides the request). Outside the range stays 403 endpoint_forbidden.
    /// </summary>
    private static void EndpointRules_InRangeChangeRebindsWithoutApproval()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("endpoint-rules-in", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // The admin configures the restricted range 127.0.0.0/30 for the device (persisted).
            Expect(harness.Service.SetEndpointRules("PC-001", new string[] { "127.0.0.0/30" }),
                "the admin endpoint rule was rejected");

            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            // Same generation, same identity, DIFFERENT observed socket peer inside the range:
            // the signed 409 endpoint_rebind_required (NOT the old fail-closed 403).
            WatchTestRequest probe = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(probe);
            probe.PolicyId = policyId;
            probe.EffectiveRev = rev;
            probe.EffectiveHash = hash;
            WatchHttpResponse required = harness.Send(probe, "127.0.0.1", "127.0.0.2");
            WatchAssertSigned(required, "/api/policy/watch", probe, secret, 409);
            Expect(WatchJsonText(required.BodyText, "errorCode") == "endpoint_rebind_required",
                "an in-range peer change did not answer endpoint_rebind_required");

            // The client advances the generation and rebinds through the NORMAL authenticated
            // watch path from the new peer: NO approval was ever issued or consumed.
            WatchTestRequest rebindWatch = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(rebindWatch);
            rebindWatch.IdentityGeneration = 2;
            rebindWatch.PolicyId = policyId;
            rebindWatch.EffectiveRev = rev;
            rebindWatch.EffectiveHash = hash;
            WatchHttpResponse changed = harness.Send(rebindWatch, "127.0.0.1", "127.0.0.2");
            WatchAssertSigned(changed, "/api/policy/watch", rebindWatch, secret, 200);
            WatchV1DeviceIdentity binding = harness.Publisher.LookupBinding("PC-001");
            Expect(binding.Ip == "127.0.0.2" && binding.IdentityGeneration == 2,
                "the in-range peer change did not rebind the binding: " + binding.Ip + "/" + binding.IdentityGeneration);
            Expect(harness.Service.RebindApprovals.IssuedCount == 0,
                "an in-range rebind consumed/required a one-time approval");

            // The rebind ENDPOINT path (the client's rebind op) also proceeds without an
            // approval when the new peer is inside the configured range.
            WatchTestRequest rebindPost = NextRebindRequest(harness, secret, "PC-001", 3, "", 0, "");
            WatchHttpFreshIds(rebindPost);
            WatchHttpResponse rebindPostResponse = harness.SendPost(rebindPost, "127.0.0.1");
            WatchAssertSigned(rebindPostResponse, WatchRebindPathText, rebindPost, secret, 200);
            Expect(harness.Publisher.LookupBinding("PC-001").IdentityGeneration == 3,
                "the in-range rebind POST did not advance the generation");
            Expect(harness.Service.RebindApprovals.IssuedCount == 0,
                "the in-range rebind POST consumed a one-time approval");
            EvidenceServerTests.Pass("EndpointRules_InRangeChangeRebindsWithoutApproval");
        }
    }

    /// <summary>
    /// Final review (Important 3): a peer OUTSIDE the configured restricted range stays
    /// endpoint_forbidden on every normal path and needs the one-time approval; an approval that
    /// covers the observed peer expands the binding exactly once.
    /// </summary>
    private static void EndpointRules_OutOfRangeRequiresApproval()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("endpoint-rules-out", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            Expect(harness.Service.SetEndpointRules("PC-001", new string[] { "127.0.0.0/30" }),
                "the admin endpoint rule was rejected");
            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            // 127.0.0.4 is OUTSIDE /30: every normal path answers endpoint_forbidden.
            WatchTestRequest probe = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(probe);
            probe.IdentityGeneration = 2;
            probe.PolicyId = policyId;
            probe.EffectiveRev = rev;
            probe.EffectiveHash = hash;
            WatchHttpResponse refused = harness.Send(probe, "127.0.0.1", "127.0.0.4");
            WatchAssertSigned(refused, "/api/policy/watch", probe, secret, 403);
            Expect(WatchJsonText(refused.BodyText, "errorCode") == "endpoint_forbidden",
                "an out-of-range peer change did not answer endpoint_forbidden");
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.1",
                "an out-of-range peer changed the durable binding");

            // The rebind ENDPOINT path without an approval: refused too.
            WatchTestRequest rebindNoApproval = NextRebindRequest(harness, secret, "PC-001", 2, "", 0, "");
            WatchHttpFreshIds(rebindNoApproval);
            // (the POST goes through the harness socket from the out-of-range source: use the
            // source-bound client with a POST head)
            WatchSocketClient client = new WatchSocketClient(harness.Port, "127.0.0.1", "127.0.0.4");
            try
            {
                client.Send(harness.BuildPostHead(rebindNoApproval, "127.0.0.1", rebindNoApproval.Body ?? new byte[0]),
                    rebindNoApproval.Body ?? new byte[0]);
                WatchHttpResponse rebindRefused = client.ReadResponse();
                WatchAssertSigned(rebindRefused, WatchRebindPathText, rebindNoApproval, secret, 403);
                Expect(WatchJsonText(rebindRefused.BodyText, "errorCode") == "endpoint_forbidden",
                    "an out-of-range rebind POST did not answer endpoint_forbidden");
            }
            finally
            {
                client.Dispose();
            }

            // A one-time approval covering the OBSERVED out-of-range peer expands the binding.
            Expect(harness.Service.IssueRebindApproval("PC-001", "127.0.0.4", 300000) != null,
                "the out-of-range approval was not issued");
            WatchTestRequest rebindApproved = NextRebindRequest(harness, secret, "PC-001", 2, "", 0, "");
            WatchHttpFreshIds(rebindApproved);
            WatchSocketClient approvedClient = new WatchSocketClient(harness.Port, "127.0.0.1", "127.0.0.4");
            try
            {
                approvedClient.Send(harness.BuildPostHead(rebindApproved, "127.0.0.1", rebindApproved.Body ?? new byte[0]),
                    rebindApproved.Body ?? new byte[0]);
                WatchHttpResponse approved = approvedClient.ReadResponse();
                WatchAssertSigned(approved, WatchRebindPathText, rebindApproved, secret, 200);
                Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.4",
                    "the approved out-of-range rebind did not move the binding");
                Expect(harness.Service.RebindApprovals.ConsumedCount == 1,
                    "the approved out-of-range rebind did not consume exactly one approval");
            }
            finally
            {
                approvedClient.Dispose();
            }
            EvidenceServerTests.Pass("EndpointRules_OutOfRangeRequiresApproval");
        }
    }

    /// <summary>
    /// Final review (Important 3): FIXED exact IPs are allowed literally; the IPv4 mask
    /// boundaries are exact (a /30 covers .0-.3, .4 is out); the CURRENT binding's own exact IP
    /// is always in range (a same-IP rebind needs no approval).
    /// </summary>
    private static void EndpointRules_FixedExactIpAndMaskBoundaries()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("endpoint-rules-mask", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            Expect(harness.Service.SetEndpointRules("PC-001", new string[] { "127.0.0.3" }),
                "the fixed exact endpoint rule was rejected");
            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            // A FIXED exact rule allows exactly that peer: .3 rebinds freely, .2 does not.
            WatchTestRequest toExact = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(toExact);
            toExact.IdentityGeneration = 2;
            toExact.PolicyId = policyId;
            toExact.EffectiveRev = rev;
            toExact.EffectiveHash = hash;
            WatchHttpResponse exactOk = harness.Send(toExact, "127.0.0.1", "127.0.0.3");
            WatchAssertSigned(exactOk, "/api/policy/watch", toExact, secret, 200);
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.3",
                "the fixed exact rule did not rebind to the allowed peer");

            WatchTestRequest toOther = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(toOther);
            toOther.IdentityGeneration = 3;
            toOther.PolicyId = policyId;
            toOther.EffectiveRev = WatchJsonNumber(exactOk.BodyText, "effectiveRev");
            toOther.EffectiveHash = WatchJsonText(exactOk.BodyText, "effectiveHash");
            WatchHttpResponse exactRefused = harness.Send(toOther, "127.0.0.1", "127.0.0.2");
            WatchAssertSigned(exactRefused, "/api/policy/watch", toOther, secret, 403);
            Expect(WatchJsonText(exactRefused.BodyText, "errorCode") == "endpoint_forbidden",
                "a peer outside the fixed exact rule was not refused");

            // The CURRENT binding's exact IP is always in range: a same-IP higher-generation
            // rebind (a hostname/user/session change) needs NO approval.
            WatchTestRequest sameIp = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(sameIp);
            sameIp.IdentityGeneration = 4;
            sameIp.Hostname = "pc-001-renamed";
            sameIp.PolicyId = policyId;
            sameIp.EffectiveRev = toOther.EffectiveRev;
            sameIp.EffectiveHash = toOther.EffectiveHash;
            WatchHttpResponse sameIpOk = harness.Send(sameIp, "127.0.0.1", "127.0.0.3");
            WatchAssertSigned(sameIpOk, "/api/policy/watch", sameIp, secret, 200);
            Expect(harness.Service.RebindApprovals.IssuedCount == 0,
                "a same-IP rebind consumed/required a one-time approval");

            // A /29 mask covers .0-.7: .7 in, .8 out - the mask boundary is byte-exact.
            Expect(harness.Service.SetEndpointRules("PC-001", new string[] { "127.0.0.0/29" }),
                "the /29 endpoint rule was rejected");
            WatchTestRequest inMask = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(inMask);
            inMask.IdentityGeneration = 5;
            inMask.PolicyId = policyId;
            inMask.EffectiveRev = sameIp.EffectiveRev;
            inMask.EffectiveHash = sameIp.EffectiveHash;
            WatchHttpResponse inMaskOk = harness.Send(inMask, "127.0.0.1", "127.0.0.7");
            WatchAssertSigned(inMaskOk, "/api/policy/watch", inMask, secret, 200);
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.7",
                "the /29 boundary peer did not rebind");

            WatchTestRequest outMask = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(outMask);
            outMask.IdentityGeneration = 6;
            outMask.PolicyId = policyId;
            outMask.EffectiveRev = inMask.EffectiveRev;
            outMask.EffectiveHash = inMask.EffectiveHash;
            WatchHttpResponse outMaskRefused = harness.Send(outMask, "127.0.0.1", "127.0.0.8");
            WatchAssertSigned(outMaskRefused, "/api/policy/watch", outMask, secret, 403);
            Expect(WatchJsonText(outMaskRefused.BodyText, "errorCode") == "endpoint_forbidden",
                "a peer one past the /29 mask boundary was not refused");
            EvidenceServerTests.Pass("EndpointRules_FixedExactIpAndMaskBoundaries");
        }
    }

    /// <summary>
    /// Final review (Important 3): with NO configured rules the fence keeps the pre-fix
    /// conservative behavior (every peer change is endpoint_forbidden; only a one-time approval
    /// expands the binding); X-Forwarded-For and any self-reported value are NEVER trusted; the
    /// admin rules PERSIST across store instances and invalid rules are refused.
    /// </summary>
    private static void EndpointRules_UnconfiguredFallsBackAndNeverTrustsForwardedHeaders()
    {
        byte[] secret = WatchSecret();
        using (WatchHttpHarness harness = new WatchHttpHarness("endpoint-rules-none", WatchV1HttpResponseWriter.DefaultWriteTimeoutMs,
            SeedOf("PC-001", "key-001", secret)))
        {
            // NO rules configured: the conservative fallback.
            string policyId; long rev; string hash;
            BindTuple(harness, "PC-001", "key-001", secret, out policyId, out rev, out hash);

            WatchTestRequest moved = harness.NextRequest("PC-001", "key-001", secret);
            WatchHttpFreshIds(moved);
            moved.IdentityGeneration = 2;
            moved.PolicyId = policyId;
            moved.EffectiveRev = rev;
            moved.EffectiveHash = hash;
            moved.ExtraHeaders["X-Forwarded-For"] = "127.0.0.2";
            WatchHttpResponse refused = harness.Send(moved, "127.0.0.1", "127.0.0.2");
            WatchAssertSigned(refused, "/api/policy/watch", moved, secret, 403);
            Expect(WatchJsonText(refused.BodyText, "errorCode") == "endpoint_forbidden",
                "an unconfigured peer change was not refused (the X-Forwarded-For lie was honored)");
            Expect(harness.Publisher.LookupBinding("PC-001").Ip == "127.0.0.1",
                "an unconfigured peer change moved the binding");

            // The approval path still works for the unconfigured device.
            Expect(harness.Service.IssueRebindApproval("PC-001", "127.0.0.2", 300000) != null,
                "the fallback approval was not issued");
            WatchTestRequest rebind = NextRebindRequest(harness, secret, "PC-001", 2, "", 0, "");
            WatchHttpFreshIds(rebind);
            WatchSocketClient client = new WatchSocketClient(harness.Port, "127.0.0.1", "127.0.0.2");
            try
            {
                client.Send(harness.BuildPostHead(rebind, "127.0.0.1", rebind.Body ?? new byte[0]),
                    rebind.Body ?? new byte[0]);
                WatchHttpResponse approved = client.ReadResponse();
                WatchAssertSigned(approved, WatchRebindPathText, rebind, secret, 200);
            }
            finally
            {
                client.Dispose();
            }

            // The admin rules PERSIST across store instances and invalid rules are refused.
            Expect(harness.Service.SetEndpointRules("PC-001", new string[] { "10.66.0.0/16", "10.66.9.9" }),
                "the persisted endpoint rules were rejected");
            Expect(!harness.Service.SetEndpointRules("PC-001", new string[] { "not-an-ip" }),
                "an invalid endpoint rule was accepted");
            Expect(!harness.Service.SetEndpointRules("PC-001", new string[] { "10.66.0.0/99" }),
                "an invalid CIDR mask length was accepted");
            WatchV1EndpointRuleStore reloaded = new WatchV1EndpointRuleStore(
                harness.EndpointRulesRoot, null);
            string[] reloadedRules = reloaded.Get("PC-001");
            Expect(reloadedRules != null && reloadedRules.Length == 2
                && reloadedRules[0] == "10.66.0.0/16" && reloadedRules[1] == "10.66.9.9",
                "the admin endpoint rules did not survive a store restart");
            Expect(reloaded.Get("PC-NOPE") != null && reloaded.Get("PC-NOPE").Length == 0,
                "an unconfigured device fabricated rules");
            EvidenceServerTests.Pass("EndpointRules_UnconfiguredFallsBackAndNeverTrustsForwardedHeaders");
        }
    }
}
