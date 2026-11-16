// ============================================================================
// NetGuard Watch v1 Task 13 test bundle (tests/WatchV1GuardTests.cs)
//
// Guard/Overlay local consumers and the full-bundle mode (spec 8.3/8.4/9.1/
// 10.2): the signed HKLM cache is the ONLY policy source Guard/Overlay consume
// in Watch mode, the Service owns the policy network and the authenticated
// heartbeat, and the full-bundle gate defaults to Legacy.
//
//   Runner suite  the Command Contract: [temp-root] [--suite <name>], "All"
//                 reserved, an unknown suite or zero matching tests exits 2.
//   Bundle suite   Guard_WatchModeNeverStartsIndependentPolicyHttp,
//                 Guard_LocalEventAppliesLatestVerifiedCache,
//                 Overlay_HeartbeatCannotOverwriteWatchCache,
//                 Overlay_NonActiveSessionUsesSafeBaseline,
//                 Bundle_PartialOrUserModeKeepsLegacyChannels,
//                 Bundle_CacheEventLossRecoversWithinTwoSeconds,
//                 Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit.
//
// The fixture NEVER writes HKLM and NEVER touches release/production data: the
// consumer stores are in-memory overrides of IWatchV1PolicyCacheStore, the hint
// events use Local\ test names, the marker files use temp directories, and the
// process-identity test drives the REAL production composition
// (NetGuard.Service.WatchV1ServiceWatch.CreateBundle + the production
// WatchV1ServiceTransportFactory) WITHOUT Start - no HKLM write, no production
// event signal. The only real sockets are three aborted dials to the reserved
// TEST range 127.254.1.7:8788 (instant loopback refusal).
//
// Compiled by tests/run_watch_v1_guard_tests.cmd with the real product sources
// (WatermarkGuard.cs, WatermarkOverlay.cs, WatermarkService.cs, the Watch v1
// shared sources) into one .NET 3.5 / C# 3 test exe - no Task/async/await, no
// System.Text.Json, no HttpClient, no RegistryView, no post-3.5 APIs.
// ============================================================================

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NetGuard.Guard;
using NetGuard.Service;
using NetGuard.Watermark;

internal static class WatchV1GuardTests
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
        tests.Add(new TestEntry("Guard_RunnerMatchesCommandContract", "Runner", Guard_RunnerMatchesCommandContract));
        // Task 13 (Watch v1): the Guard/Overlay local consumers and the full-bundle gate.
        tests.Add(new TestEntry("Guard_WatchModeNeverStartsIndependentPolicyHttp", "Bundle", Guard_WatchModeNeverStartsIndependentPolicyHttp));
        tests.Add(new TestEntry("Guard_LocalEventAppliesLatestVerifiedCache", "Bundle", Guard_LocalEventAppliesLatestVerifiedCache));
        tests.Add(new TestEntry("Overlay_HeartbeatCannotOverwriteWatchCache", "Bundle", Overlay_HeartbeatCannotOverwriteWatchCache));
        tests.Add(new TestEntry("Overlay_NonActiveSessionUsesSafeBaseline", "Bundle", Overlay_NonActiveSessionUsesSafeBaseline));
        tests.Add(new TestEntry("Bundle_PartialOrUserModeKeepsLegacyChannels", "Bundle", Bundle_PartialOrUserModeKeepsLegacyChannels));
        tests.Add(new TestEntry("Bundle_CacheEventLossRecoversWithinTwoSeconds", "Bundle", Bundle_CacheEventLossRecoversWithinTwoSeconds));
        tests.Add(new TestEntry("Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit", "Bundle",
            Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit));
        // Task 13 fix round 1 (I1): the capability markers are a BUILD property, not a
        // mode property - a Legacy start publishes them, so the fresh-bundle activation
        // order can never circularly wait for Watch mode.
        tests.Add(new TestEntry("Bundle_PublishesCapabilityMarkerInLegacyMode", "Bundle", Bundle_PublishesCapabilityMarkerInLegacyMode));
        tests.Add(new TestEntry("Bundle_FreshStartActivationOrderHasNoCircularWait", "Bundle",
            Bundle_FreshStartActivationOrderHasNoCircularWait));
        return tests;
    }

    // ============================== fixtures ==============================

    /// <summary>An in-memory policy cache store: the tests never write HKLM.</summary>
    private sealed class MemoryStore : IWatchV1PolicyCacheStore
    {
        private string _wire;
        internal int Loads;
        internal int Saves;

        public string Load()
        {
            Loads++;
            return _wire;
        }

        public void Save(string wire)
        {
            Saves++;
            _wire = wire;
        }
    }

    /// <summary>
    /// The LOCAL cache HMAC key: the SAME legacy derivation Guard/Overlay verify
    /// with (SHA256("&lt;UninstallKeyHash&gt;|NetGuardPolicyCache|v2.16") over the baked
    /// uninstall key hash). The fixture wires must pass the production consumer
    /// verification, not a test-only key.
    /// </summary>
    private static byte[] LocalPolicyKey()
    {
        string material = BakedConfig.UninstallKeyHash + "|NetGuardPolicyCache|v2.16";
        using (SHA256 sha = SHA256.Create())
            return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
    }

    private static string Hex(byte[] bytes)
    {
        StringBuilder text = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; i++) text.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
        return text.ToString();
    }

    private static WatchV1CacheWriter NewWriter(IWatchV1PolicyCacheStore store)
    {
        return new WatchV1CacheWriter(store, LocalPolicyKey(), null);
    }

    private static WatchV1Identity Ident(string username, long sessionId, long logonId, long generation)
    {
        WatchV1Identity identity = new WatchV1Identity();
        identity.DeviceId = "PC-001";
        identity.Hostname = "PC-001";
        identity.Username = username;
        identity.SessionId = sessionId;
        identity.LogonId = logonId;
        identity.IdentityGeneration = generation;
        identity.Provisioned = true;
        return identity;
    }

    private static string HashOf(string policyId)
    {
        using (SHA256 sha = SHA256.Create())
            return "sha256:" + Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(policyId)));
    }

    private static void WriteReadyWire(IWatchV1PolicyCacheStore store, WatchV1Identity identity,
        string policyId, long rev, string kv)
    {
        WatchV1CacheWriteResult result = NewWriter(store).WriteReady(
            policyId, rev, HashOf(policyId), kv, identity, "10.1.1.1", "watch");
        Expect(result == WatchV1CacheWriteResult.Written, "the fixture ready wire was rejected: " + result);
    }

    private static void WritePendingWire(IWatchV1PolicyCacheStore store, WatchV1Identity identity)
    {
        WatchV1CacheWriteResult result = NewWriter(store).WriteIdentityPending(identity, "10.1.1.1");
        Expect(result == WatchV1CacheWriteResult.Written, "the fixture pending wire was rejected: " + result);
    }

    /// <summary>An old-service / user-mode legacy wire: business KV + "#hmac=" (no watch_ lines).</summary>
    private static string LegacyWire(string kv)
    {
        string body = (kv == null || kv.Length == 0 ? "screenshot_policy=audit\n" : kv);
        if (body[body.Length - 1] != '\n') body += "\n";
        using (HMACSHA256 h = new HMACSHA256(LocalPolicyKey()))
            return body + "#hmac=" + Hex(h.ComputeHash(Encoding.UTF8.GetBytes(body)));
    }

    // ====================== reflection on private members ======================

    private static object Field(object target, string name)
    {
        Type type = target as Type;
        object instance = type == null ? target : null;
        if (type == null) type = target.GetType();
        FieldInfo field = type.GetField(name,
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (field == null) throw new MissingFieldException(type.FullName + "." + name);
        return field.GetValue(instance);
    }

    private static void SetField(object target, string name, object value)
    {
        Type type = target as Type;
        object instance = type == null ? target : null;
        if (type == null) type = target.GetType();
        FieldInfo field = type.GetField(name,
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (field == null) throw new MissingFieldException(type.FullName + "." + name);
        field.SetValue(instance, value);
    }

    private static string GuardScreenshotPolicy()
    {
        return (string)Field(typeof(GuardProgram), "_screenshotPolicy");
    }

    /// <summary>The temp dirs the guard tests created (deleted best-effort at the end of Main).</summary>
    private static readonly List<string> TempDirs = new List<string>();

    private static void ResetGuardWatchConsumer()
    {
        // each guard test starts from a clean consumer: no applied cacheSeq, a
        // stopped HTTP policy loop and a fresh decision state. _appDir is
        // redirected into a temp directory so the production ApplyPolicyKeyValueLines
        // guard_policy.log write never pollutes the working tree.
        string tempDir = Path.Combine(Path.GetTempPath(), "ng-guard-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        TempDirs.Add(tempDir);
        SetField(typeof(GuardProgram), "_appDir", tempDir);
        SetField(typeof(GuardProgram), "_watchAppliedCacheSeq", -1L);
        SetField(typeof(GuardProgram), "_httpPolicyLoopStop", true);
        SetField(typeof(GuardProgram), "_lastHttpPolicyAt", DateTime.MinValue);
        GuardProgram.HttpPolicyUrlOverride = "http://127.254.1.7:8788/api/policy";
        GuardProgram.WatchEventNameOverride = "Local\\NetGuardWatchV1GuardTests_" + Guid.NewGuid().ToString("N");
    }

    // ======================= overlay form fixture =======================

    private sealed class NullFrameSurfaceFactory : IFrameSurfaceFactory
    {
        public Bitmap Create(int width, int height, PixelFormat format)
        {
            return new Bitmap(1, 1, format);
        }
    }

    private sealed class NullFramePresenter : ILayeredFramePresenter
    {
        public bool Present(Bitmap frame, Rectangle virtualBounds, out int win32Error)
        {
            win32Error = 0;
            return true;
        }
    }

    private static WatermarkForm NewOverlayForm()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 800));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { key }), 1L);
        return WatermarkForm.CreateRenderingTestInstance(
            topology, new NullFrameSurfaceFactory(), new NullFramePresenter());
    }

    // ============================== tests ==============================

    private static void Guard_RunnerMatchesCommandContract()
    {
        List<TestEntry> registered = RegisteredTests();
        List<TestEntry> selected = new List<TestEntry>();
        Expect(SelectTests(registered, "suite-does-not-exist", selected) == 2 && selected.Count == 0,
            "an unknown guard suite did not return exit code 2");
        selected.Clear();
        Expect(SelectTests(new List<TestEntry>(), "Bundle", selected) == 2 && selected.Count == 0,
            "zero matching guard tests did not return exit code 2");
        selected.Clear();
        Expect(SelectTests(registered, "All", selected) == 0 && selected.Count == registered.Count,
            "the reserved All suite did not select the complete guard suite");
        string root;
        string suite;
        Expect(ParseArguments(new string[] { "C:\\tmp\\fresh-root", "--suite", "Bundle" }, out root, out suite) == 0
            && root == "C:\\tmp\\fresh-root" && suite == "Bundle",
            "a root before --suite was not accepted as the first non-option argument");
        Expect(ParseArguments(new string[] { "--suite", "Bundle", "C:\\tmp\\fresh-root" }, out root, out suite) == 0
            && root == "C:\\tmp\\fresh-root" && suite == "Bundle",
            "a root after --suite was not accepted as the first non-option argument");
        Expect(ParseArguments(new string[] { "C:\\tmp\\fresh-root" }, out root, out suite) == 0
            && root == "C:\\tmp\\fresh-root" && suite == "All",
            "a bare root was treated as a suite name");
        Expect(ParseArguments(new string[] { "C:\\tmp\\fresh-root", "C:\\other-root" }, out root, out suite) == 2,
            "a second root argument was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "--suite" }, out root, out suite) == 2,
            "a --suite without a value was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "--suite", "Bundle", "--suite", "Runner" }, out root, out suite) == 2,
            "a repeated --suite was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "--unknown" }, out root, out suite) == 2,
            "an unknown option was not rejected with exit code 2");
        Expect(ParseArguments(new string[] { "" }, out root, out suite) == 2,
            "an empty argument was not rejected with exit code 2");
        Console.WriteLine("PASS Guard_RunnerMatchesCommandContract");
    }

    /// <summary>
    /// Watch mode (a VERIFIED v1 wire) must never start Guard's independent HTTP
    /// policy loop: the Service owns the policy network exclusively (spec 10.2),
    /// and the 120 s HTTP-freshness priority can never skip the local cache.
    /// </summary>
    private static void Guard_WatchModeNeverStartsIndependentPolicyHttp()
    {
        ResetGuardWatchConsumer();
        int startsBefore = GuardProgram.HttpPolicyLoopStarts;
        MemoryStore store = new MemoryStore();
        WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-a", 7,
            "screenshot_policy=audit\npolicy_id=pol-a\npolicy_rev=7\npolicy_hash=fnv-a\n");
        GuardProgram.WatchCacheStoreOverride = store;
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Watch,
            "a verified v1 wire did not resolve Watch mode");

        // the production start path: the thread must never be created in Watch mode
        Expect(!GuardProgram.HttpPolicyLoopShouldRun(),
            "Watch mode decided to run the independent HTTP policy loop");
        Expect(!GuardProgram.StartHttpPolicyLoop(),
            "Watch mode started the independent HTTP policy loop");
        Expect(GuardProgram.HttpPolicyLoopStarts - startsBefore == 0,
            "the independent HTTP policy thread started in Watch mode");

        // Legacy contrast: no v1 wire at all (a user-mode install / an old
        // service) keeps the old channel (the started loop is stopped by the
        // reset stop flag: no test ever dials a real server).
        GuardProgram.WatchCacheStoreOverride = new MemoryStore();
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Legacy,
            "no local v1 wire resolved Watch mode");
        Expect(GuardProgram.StartHttpPolicyLoop(),
            "Legacy mode did not start the independent HTTP policy loop");
        Expect(GuardProgram.HttpPolicyLoopStarts - startsBefore == 1,
            "the Legacy HTTP policy thread start was not recorded");
        SetField(typeof(GuardProgram), "_httpPolicyLoopStop", true);   // stop the test thread
        GuardProgram.WatchCacheStoreOverride = null;
        Console.WriteLine("PASS Guard_WatchModeNeverStartsIndependentPolicyHttp");
    }

    /// <summary>
    /// The local hint event wakes the Guard consumer; the tick RE-READS the full
    /// cache, re-verifies and compares cacheSeq (never trusting the event), and a
    /// tampered wire fails closed (spec 8.4).
    /// </summary>
    private static void Guard_LocalEventAppliesLatestVerifiedCache()
    {
        ResetGuardWatchConsumer();
        MemoryStore store = new MemoryStore();
        WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-a", 7,
            "screenshot_policy=audit\npolicy_id=pol-a\npolicy_rev=7\npolicy_hash=fnv-a\n");
        GuardProgram.WatchCacheStoreOverride = store;
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Watch, "the fixture did not resolve Watch mode");

        // the initial apply: the audit policy is live and enforced immediately
        Expect(GuardProgram.RunWatchPolicyTick(), "the first local tick did not apply the ready wire");
        Expect(GuardScreenshotPolicy() == "audit", "the local cache did not apply the audit policy");

        // the service signals the hint event FIRST, then writes an even NEWER
        // wire: the tick must consume the CURRENT verified cache at tick time,
        // never anything captured at signal time
        WatchV1PolicyEvent hint = WatchV1PolicyEvent.CreateServiceEvent(
            GuardProgram.WatchEventName(), "D:(A;;0x1F0003;;;WD)");
        try
        {
            Expect(hint != null && hint.Signal(), "the test could not signal the hint event");
            WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-b", 8,
                "screenshot_policy=block\npolicy_id=pol-b\npolicy_rev=8\npolicy_hash=fnv-b\n");
            Expect(GuardProgram.RunWatchPolicyTick(), "the tick after the hint event did not apply");
            Expect(GuardScreenshotPolicy() == "block",
                "the tick did not re-read the CURRENT cache after the event (or applied the stale event content)");

            // a repeated tick with the same cacheSeq applies nothing
            Expect(!GuardProgram.RunWatchPolicyTick(), "an unchanged cacheSeq re-applied the policy");

            // a tampered wire fails closed: the block policy survives untouched
            store.Save("watch_version=1\nwatch_state=ready\nwatch_policy_id=pol-c\n"
                + "watch_effective_rev=99\nwatch_effective_hash=" + HashOf("pol-c") + "\n"
                + "watch_identity_hash=" + new string('a', 64) + "\nwatch_identity_generation=5\n"
                + "watch_cache_seq=99\nwatch_high_water_rev=99\nwatch_source=watch\n"
                + "screenshot_policy=allow\n#hmac=" + new string('0', 64));
            Expect(hint.Signal(), "the test could not signal the hint event again");
            Expect(!GuardProgram.RunWatchPolicyTick(), "a tampered wire was applied by the local tick");
            Expect(GuardScreenshotPolicy() == "block", "the tampered wire changed the enforced policy");
        }
        finally
        {
            if (hint != null) hint.Dispose();
            GuardProgram.WatchCacheStoreOverride = null;
        }
        Console.WriteLine("PASS Guard_LocalEventAppliesLatestVerifiedCache");
    }

    /// <summary>
    /// Watch mode: the Overlay heartbeat keeps reporting online state but the
    /// response can NEVER apply or overwrite the local Watch cache policy
    /// (spec 9.1: Guard/Overlay no longer compete for policy through the
    /// heartbeat).
    /// </summary>
    private static void Overlay_HeartbeatCannotOverwriteWatchCache()
    {
        WatermarkForm form = NewOverlayForm();
        try
        {
            MemoryStore store = new MemoryStore();
            WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-a", 7,
                "screenshot_policy=block\nopacity=90\nemp_id=alice\npolicy_id=pol-a\npolicy_rev=7\npolicy_hash=fnv-a\n");
            form.WatchCacheStoreOverride = store;
            form.BundleMode = WatchV1BundleMode.Watch;
            Expect(form.RunWatchCacheTick(), "the first Watch tick did not apply the ready wire");
            Expect((int)Field(form, "_opacity") == 90, "the Watch tick did not apply the cached opacity");
            Expect((string)Field(form, "_empId") == "alice", "the Watch tick did not apply the cached emp_id");
            Expect((string)Field(form, "_screenshotPolicy") == "block", "the Watch tick did not apply the cached screenshot policy");
            Expect((int)Field(form, "_appliedRev") == 7, "the Watch tick did not adopt the cached policy_rev");

            // an unchanged cacheSeq applies nothing
            Expect(!form.RunWatchCacheTick(), "an unchanged cacheSeq re-applied the overlay policy");

            // the heartbeat response carries a DIFFERENT policy: online state is
            // still reported, but NOT ONE policy field may move
            int posts = 0;
            form.HeartbeatPostOverride = delegate(string json)
            {
                posts++;
                return "{\"policyRev\":99,\"policyHash\":\"zzz\",\"screenshotPolicy\":\"allow\","
                    + "\"opacity\":10,\"empId\":\"mallory\",\"template\":\"HEARTBEAT-WINS\"}";
            };
            Expect(form.RunHeartbeatRound(), "the Watch-mode heartbeat round failed");
            Expect(posts == 1, "the Watch-mode heartbeat did not post its online report");
            Expect((int)Field(form, "_opacity") == 90, "the heartbeat response overwrote the cached opacity");
            Expect((string)Field(form, "_empId") == "alice", "the heartbeat response overwrote the cached emp_id");
            Expect((string)Field(form, "_screenshotPolicy") == "block",
                "the heartbeat response overwrote the cached screenshot policy");
            Expect((int)Field(form, "_appliedRev") == 7, "the heartbeat response overwrote the applied rev");
            Expect((string)Field(form, "_watermarkTemplate") != "HEARTBEAT-WINS",
                "the heartbeat response overwrote the cached template");
            Expect(Field(form, "_lastHklmPolicyText") == null,
                "the Watch-mode heartbeat still drove the HKLM change-detection path");
        }
        finally
        {
            form.Dispose();
        }
        Console.WriteLine("PASS Overlay_HeartbeatCannotOverwriteWatchCache");
    }

    /// <summary>
    /// identity-pending/revoked wires apply the SAME fixed SafeBaseline - no
    /// previous-user field survives the old incremental parser semantics - and
    /// a NON-ACTIVE session never consumes the active user's ready content
    /// (spec 8.3).
    /// </summary>
    private static void Overlay_NonActiveSessionUsesSafeBaseline()
    {
        WatermarkForm form = NewOverlayForm();
        try
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);   // an interactive session
            MemoryStore store = new MemoryStore();
            WriteReadyWire(store, Ident("alice", 1, 100, 5), "pol-alice", 7,
                "screenshot_policy=audit\nopacity=90\nemp_id=alice\nbadge_pos_x=120\nbadge_pos_y=60\npolicy_rev=7\n");
            form.WatchCacheStoreOverride = store;
            form.BundleMode = WatchV1BundleMode.Watch;
            Expect(form.RunWatchCacheTick(), "the first Watch tick did not apply the ready wire");
            Expect((string)Field(form, "_empId") == "alice", "the active-session tick did not apply alice's policy");
            Expect((int)Field(form, "_badgePosX") == 120 && (int)Field(form, "_badgePosY") == 60,
                "the active-session tick did not apply the cached badge position");

            // (a) a session change: the pending wire carries the EXACT SafeBaseline;
            // badge_pos_x/badge_pos_y and emp_id from the previous user cannot survive
            WritePendingWire(store, Ident("bob", 2, 200, 6));
            Expect(form.RunWatchCacheTick(), "the pending wire was not applied");
            Expect((string)Field(form, "_empId") == "", "identity-pending kept the previous user's emp_id");
            Expect((int)Field(form, "_badgePosX") == 1000 && (int)Field(form, "_badgePosY") == 0,
                "identity-pending kept the previous user's badge_pos residue");
            Expect((int)Field(form, "_opacity") == 22, "identity-pending did not apply the SafeBaseline opacity");
            Expect((string)Field(form, "_screenshotPolicy") == "block",
                "identity-pending did not apply the SafeBaseline screenshot block");
            Expect((int)Field(form, "_appliedRev") == 0, "identity-pending did not reset the applied rev");

            // (b) a ready wire for the NEW user while THIS overlay's session is
            // interactive: the new active identity's content IS consumed
            WriteReadyWire(store, Ident("bob", 2, 200, 6), "pol-bob", 9,
                "screenshot_policy=allow\nopacity=77\nemp_id=bob\nbadge_pos_x=330\nbadge_pos_y=440\npolicy_rev=9\n");
            Expect(form.RunWatchCacheTick(), "the re-interactive tick did not run");
            Expect((string)Field(form, "_empId") == "bob", "the interactive session did not consume bob's ready wire");
            Expect((int)Field(form, "_opacity") == 77, "the interactive session did not apply bob's opacity");
            Expect((int)Field(form, "_badgePosX") == 330 && (int)Field(form, "_badgePosY") == 440,
                "the interactive session did not apply bob's badge position");

            // (c) the SAME session goes NON-ACTIVE (locked/disconnected): a NEW
            // ready wire for the active user must NOT be consumed - the fixed
            // SafeBaseline is applied instead
            SetField(typeof(WatermarkForm), "_uiSessionLocked", true);
            WriteReadyWire(store, Ident("bob", 2, 200, 6), "pol-bob2", 10,
                "screenshot_policy=watermark\nopacity=66\nemp_id=bob\nbadge_pos_x=110\nbadge_pos_y=220\npolicy_rev=10\n");
            Expect(form.RunWatchCacheTick(), "the non-active-session tick did not run");
            Expect((string)Field(form, "_empId") == "", "a non-active session consumed the active user's emp_id");
            Expect((int)Field(form, "_opacity") == 22, "a non-active session consumed the active user's opacity");
            Expect((int)Field(form, "_badgePosX") == 1000,
                "a non-active session consumed the active user's badge position");
            Expect((string)Field(form, "_screenshotPolicy") == "block",
                "a non-active session consumed the active user's screenshot policy");

            // (d) interactive again: with NO new wire the CURRENT ready wire must be
            // re-consumed (the interactivity flip re-arms the consumption)
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            Expect(form.RunWatchCacheTick(),
                "the interactivity flip back to interactive did not re-consume the ready wire");
            Expect((string)Field(form, "_empId") == "bob",
                "the re-interactive session did not restore the ready wire content");
            Expect((int)Field(form, "_opacity") == 66,
                "the re-interactive session did not restore the current ready wire opacity");
            Expect((string)Field(form, "_screenshotPolicy") == "watermark",
                "the re-interactive session did not restore the current ready wire screenshot policy");

            // (e) the next wire is consumed normally while interactive
            WriteReadyWire(store, Ident("bob", 2, 200, 6), "pol-bob3", 11,
                "screenshot_policy=watermark\nopacity=55\nemp_id=bob\npolicy_rev=11\n");
            Expect(form.RunWatchCacheTick(), "the interactive tick after the new wire did not run");
            Expect((string)Field(form, "_empId") == "bob" && (int)Field(form, "_opacity") == 55,
                "the interactive session did not consume the new ready wire");
            Expect((string)Field(form, "_screenshotPolicy") == "watermark",
                "the interactive session did not apply the new screenshot policy");
        }
        finally
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            form.Dispose();
        }
        Console.WriteLine("PASS Overlay_NonActiveSessionUsesSafeBaseline");
    }

    /// <summary>
    /// Partial bundles, unprovisioned/user-mode installs and old services keep
    /// EVERY legacy channel: the Service bundle gate stays Legacy without BOTH
    /// consumer markers plus the controlled enablement flag, and the Guard /
    /// Overlay consumers keep their old HTTP and heartbeat policy channels when
    /// no verified v1 wire exists (spec 10.2).
    /// </summary>
    private static void Bundle_PartialOrUserModeKeepsLegacyChannels()
    {
        // (a) the SERVICE gate: partial mixes never enter Watch mode
        string dir = Path.Combine(Path.GetTempPath(), "ng-guard-bundle-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Expect(!WatchV1ServiceBundleGate.Evaluate(false, dir),
                "the Watch gate passed without the controlled enablement flag");
            WatchV1ConsumerCapability.WriteMarker(dir, WatchV1ConsumerCapability.GuardComponent);
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, dir),
                "a partial bundle (missing the overlay marker) passed the Watch gate");
            WatchV1ConsumerCapability.WriteMarker(dir, WatchV1ConsumerCapability.OverlayComponent);
            Expect(WatchV1ServiceBundleGate.Evaluate(true, dir),
                "the complete bundle did not pass the Watch gate");
            File.WriteAllText(Path.Combine(dir, WatchV1ConsumerCapability.OverlayMarkerFileName),
                "policyWatchV0 overlay 1\r\n");
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, dir),
                "a marker with a wrong capability passed the Watch gate");
            File.Delete(Path.Combine(dir, WatchV1ConsumerCapability.GuardMarkerFileName));
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, dir),
                "a bundle without the guard marker passed the Watch gate");
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }

        // (b) the consumer gate: an old service writes LEGACY wires (or nothing at
        // all) - both stay Legacy and keep the old channels
        ResetGuardWatchConsumer();
        MemoryStore legacyStore = new MemoryStore();
        legacyStore.Save(LegacyWire("screenshot_policy=watermark\nopacity=50\npolicy_rev=3\n"));
        GuardProgram.WatchCacheStoreOverride = legacyStore;
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Legacy,
            "a legacy wire (no watch_ metadata) resolved Watch mode");
        Expect(GuardProgram.StartHttpPolicyLoop(),
            "a legacy-wire device did not keep the independent HTTP policy channel");

        GuardProgram.WatchCacheStoreOverride = new MemoryStore();   // a user-mode install: no service, no wire
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Legacy,
            "a no-service user mode resolved Watch mode");
        Expect(GuardProgram.HttpPolicyLoopShouldRun(),
            "a no-service user mode lost the independent HTTP policy channel");
        SetField(typeof(GuardProgram), "_httpPolicyLoopStop", true);
        GuardProgram.WatchCacheStoreOverride = null;

        // (c) the OVERLAY legacy channel: the heartbeat response still applies
        // policy in Legacy mode (the pre-Task-13 behavior is unchanged)
        WatermarkForm form = NewOverlayForm();
        try
        {
            form.BundleMode = WatchV1BundleMode.Legacy;
            form.HeartbeatPostOverride = delegate(string json)
            {
                return "{\"policyRev\":5,\"policyHash\":\"fnv5\",\"screenshotPolicy\":\"watermark\",\"opacity\":33}";
            };
            Expect(form.RunHeartbeatRound(), "the Legacy heartbeat round failed");
            Expect((int)Field(form, "_opacity") == 33, "the Legacy heartbeat channel stopped applying opacity");
            Expect((string)Field(form, "_screenshotPolicy") == "watermark",
                "the Legacy heartbeat channel stopped applying the screenshot policy");
            Expect((int)Field(form, "_appliedRev") == 5, "the Legacy heartbeat channel stopped tracking the applied rev");
        }
        finally
        {
            form.Dispose();
        }
        Console.WriteLine("PASS Bundle_PartialOrUserModeKeepsLegacyChannels");
    }

    /// <summary>
    /// A LOST hint event (the consumer never sees the set/reset window) is
    /// recovered by the fixed 2 s LOCAL poll - never by a network request
    /// (spec 8.4).
    /// </summary>
    private static void Bundle_CacheEventLossRecoversWithinTwoSeconds()
    {
        Expect(WatchV1PolicyEvent.ConsumerPollIntervalMs == 2000,
            "the local poll fallback is not the fixed two-second interval");
        Expect(WatchV1PolicyEvent.TryOpenConsumerEvent("Local\\NetGuardWatchV1NeverCreated" + Guid.NewGuid().ToString("N")) == null,
            "opening a non-existent hint event did not return null (the consumer must poll until it exists)");

        // Guard: the hint event exists but is NEVER signaled - the poll recovers
        ResetGuardWatchConsumer();
        int startsBefore = GuardProgram.HttpPolicyLoopStarts;
        MemoryStore store = new MemoryStore();
        WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-a", 7,
            "screenshot_policy=audit\npolicy_rev=7\n");
        GuardProgram.WatchCacheStoreOverride = store;
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.RunWatchPolicyTick(), "the initial Guard tick did not apply");
        Expect(GuardScreenshotPolicy() == "audit", "the initial Guard tick did not apply the audit policy");

        WatchV1PolicyEvent hint = WatchV1PolicyEvent.CreateServiceEvent(
            GuardProgram.WatchEventName(), "D:(A;;0x1F0003;;;WD)");
        try
        {
            // the consumer opens the event wait-only and the loop's WaitOne(2000)
            // TIMES OUT (the poll fallback); no signal ever happens
            WatchV1PolicyEvent consumerSide = WatchV1PolicyEvent.TryOpenConsumerEvent(GuardProgram.WatchEventName());
            Expect(consumerSide != null, "the wait-only consumer open of an existing event failed");
            Expect(!consumerSide.WaitOne(0), "the hint event was already signaled before any write");
            consumerSide.Dispose();

            WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-b", 8,
                "screenshot_policy=block\npolicy_rev=8\n");   // NO Signal(): the hint is lost
            Expect(GuardProgram.RunWatchPolicyTick(),
                "the two-second local poll did not recover a lost hint event");
            Expect(GuardScreenshotPolicy() == "block",
                "the local poll recovery did not apply the newest verified cache");
            // the recovery path issued NO network request: the guard never started
            // its independent HTTP policy loop in Watch mode
            Expect(GuardProgram.HttpPolicyLoopStarts - startsBefore == 0,
                "the local cache recovery issued a policy HTTP request");
        }
        finally
        {
            if (hint != null) hint.Dispose();
            GuardProgram.WatchCacheStoreOverride = null;
        }

        // Overlay: the same recovery through RunWatchCacheTick
        WatermarkForm form = NewOverlayForm();
        try
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            MemoryStore overlayStore = new MemoryStore();
            WriteReadyWire(overlayStore, Ident("user-a", 1, 100, 5), "pol-a", 7,
                "screenshot_policy=audit\nopacity=40\npolicy_rev=7\n");
            form.WatchCacheStoreOverride = overlayStore;
            form.BundleMode = WatchV1BundleMode.Watch;
            Expect(form.RunWatchCacheTick(), "the initial overlay tick did not apply");
            WriteReadyWire(overlayStore, Ident("user-a", 1, 100, 5), "pol-b", 8,
                "screenshot_policy=block\nopacity=44\npolicy_rev=8\n");   // no signal: the hint is lost
            Expect(form.RunWatchCacheTick(), "the overlay poll did not recover a lost hint event");
            Expect((int)Field(form, "_opacity") == 44,
                "the overlay poll recovery did not apply the newest verified cache");
        }
        finally
        {
            form.Dispose();
        }
        Console.WriteLine("PASS Bundle_CacheEventLossRecoversWithinTwoSeconds");
    }

    /// <summary>
    /// The production bundle composition creates EXACTLY ONE WatchV1ProcessIdentity
    /// and threads it through the ONE production transport factory into the
    /// supervisor (policy), the heartbeat reporter and the later audit channel:
    /// one clientWatchId for the whole Service process, one globally increasing
    /// requestSeq (requestId/nonce stay per attempt), and one channel's Begin/abort
    /// never disturbs another channel's in-flight request (spec 5.1/8.1; Task 11
    /// fix round 1 I2). This drives the REAL construction path
    /// (WatchV1ServiceWatch.CreateBundle / WatchV1ServiceTransportFactory), never a
    /// test fixture - and never Start: no HKLM write, no production event signal.
    /// </summary>
    private static void Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit()
    {
        WatchV1ServiceBundle bundle = WatchV1ServiceWatch.CreateBundle();
        Expect(bundle != null && bundle.Process != null && bundle.TransportFactory != null
            && bundle.Supervisor != null && bundle.HeartbeatReporter != null,
            "the production bundle composition is incomplete");

        // the composition threads the ONE factory through BOTH the supervisor and
        // the heartbeat reporter (the audit channel creates its transports through
        // the same factory)
        Expect(object.ReferenceEquals(Field(bundle.Supervisor, "_transportFactory"), bundle.TransportFactory),
            "the supervisor was not built over the bundle's one production transport factory");
        Expect(object.ReferenceEquals(Field(bundle.HeartbeatReporter, "_transportFactory"), bundle.TransportFactory),
            "the heartbeat reporter was not built over the bundle's one production transport factory");

        WatchV1Credential credential = new WatchV1Credential();
        credential.DeviceId = "PC-001";
        credential.KeyId = "key-001";
        credential.Secret = new byte[32];
        // .NET 3.5 RNGCryptoServiceProvider does not implement IDisposable (no using).
        RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider();
        rng.GetBytes(credential.Secret);

        WatchV1ApmTransport policy = bundle.TransportFactory.Create(credential) as WatchV1ApmTransport;
        WatchV1ApmTransport heartbeat = bundle.TransportFactory.Create(credential) as WatchV1ApmTransport;
        WatchV1ApmTransport audit = bundle.TransportFactory.Create(credential) as WatchV1ApmTransport;
        Expect(policy != null && heartbeat != null && audit != null,
            "the production factory did not build APM transports");

        // ONE clientWatchId across the three channels
        Expect(string.Equals(policy.Correlation.ClientWatchId, bundle.Process.ClientWatchId, StringComparison.Ordinal)
            && string.Equals(heartbeat.Correlation.ClientWatchId, bundle.Process.ClientWatchId, StringComparison.Ordinal)
            && string.Equals(audit.Correlation.ClientWatchId, bundle.Process.ClientWatchId, StringComparison.Ordinal),
            "the three channels do not share ONE process clientWatchId");

        WatchV1TransportCallback sink = delegate(WatchV1AttemptCompletion completion) { };
        WatchV1TransportCall policyCall = NewTestCall("GET", WatchV1Supervisor.WatchPath, 28000, false);
        WatchV1TransportCall heartbeatCall = NewTestCall("POST", WatchV1HeartbeatReporter.HeartbeatPath, 0, true);
        WatchV1TransportCall auditCall = NewTestCall("POST", "/api/audit/upload", 0, true);

        WatchV1Attempt policyAttempt = policy.Begin(policyCall, sink);
        WatchV1Attempt heartbeatAttempt = heartbeat.Begin(heartbeatCall, sink);
        WatchV1Attempt auditAttempt = audit.Begin(auditCall, sink);

        // one GLOBAL requestSeq across the channels; requestId/nonce per attempt
        Expect(policyAttempt.RequestSeq == 1 && heartbeatAttempt.RequestSeq == 2 && auditAttempt.RequestSeq == 3,
            "requestSeq is not globally unique and increasing across the channels");
        Expect(!string.Equals(policyAttempt.Id, heartbeatAttempt.Id, StringComparison.Ordinal)
            && !string.Equals(heartbeatAttempt.Id, auditAttempt.Id, StringComparison.Ordinal)
            && !string.Equals(policyAttempt.Nonce, heartbeatAttempt.Nonce, StringComparison.Ordinal)
            && !string.Equals(heartbeatAttempt.Nonce, auditAttempt.Nonce, StringComparison.Ordinal),
            "requestId/nonce are not fresh per attempt");
        Expect(WatchV1CorrelationSharedId(heartbeatCall) == bundle.Process.ClientWatchId,
            "the heartbeat POST body did not carry the shared clientWatchId");
        Expect(WatchV1CorrelationSharedId(auditCall) == bundle.Process.ClientWatchId,
            "the audit POST body did not carry the shared clientWatchId");

        // one channel's Begin NEVER aborts another channel's in-flight attempt
        Expect(policy.Correlation.IsCurrent(policyAttempt.Id, policyAttempt.Nonce),
            "the policy attempt was not current while all three were in flight");
        Expect(heartbeat.Correlation.IsCurrent(heartbeatAttempt.Id, heartbeatAttempt.Nonce),
            "the heartbeat attempt lost currency after the policy/audit Begins");
        Expect(audit.Correlation.IsCurrent(auditAttempt.Id, auditAttempt.Nonce),
            "the audit attempt lost currency after the policy/heartbeat Begins");

        // aborting the POLICY channel never disturbs the heartbeat/audit attempts
        policy.AbortCurrent();
        Expect(heartbeat.Correlation.IsCurrent(heartbeatAttempt.Id, heartbeatAttempt.Nonce),
            "the policy channel abort killed the heartbeat attempt");
        Expect(audit.Correlation.IsCurrent(auditAttempt.Id, auditAttempt.Nonce),
            "the policy channel abort killed the audit attempt");

        // a NEW policy attempt continues the GLOBAL sequence; the other channels
        // are untouched
        WatchV1Attempt policyRetry = policy.Begin(NewTestCall("GET", WatchV1Supervisor.WatchPath, 28000, false), sink);
        Expect(policyRetry.RequestSeq == 4, "a new attempt did not continue the global requestSeq");
        Expect(heartbeat.Correlation.IsCurrent(heartbeatAttempt.Id, heartbeatAttempt.Nonce)
            && audit.Correlation.IsCurrent(auditAttempt.Id, auditAttempt.Nonce),
            "the policy retry disturbed the other channels' in-flight requests");

        // cleanup: abort every in-flight test dial (reserved TEST-range loopback)
        policy.AbortCurrent();
        heartbeat.AbortCurrent();
        audit.AbortCurrent();
        Console.WriteLine("PASS Bundle_SharesOneProcessIdentityAcrossPolicyHeartbeatAndAudit");
    }

    /// <summary>A test transport call: the URL base is the reserved TEST range (never routed anywhere real).</summary>
    private static WatchV1TransportCall NewTestCall(string method, string path, int timeoutMs, bool postBody)
    {
        WatchV1TransportCall call = new WatchV1TransportCall();
        call.Method = method;
        call.Path = path;
        call.UrlBase = "http://127.254.1.7:8788";
        call.DeviceId = "PC-001";
        call.Hostname = "PC-001";
        call.Username = "user-a";
        call.SessionId = 1;
        call.LogonId = 100;
        call.IdentityGeneration = 5;
        call.TimeoutMs = timeoutMs;
        if (postBody)
        {
            call.BodyFactory = delegate(WatchV1Attempt attempt)
            {
                return Encoding.UTF8.GetBytes("{\"watchVersion\":1,\"clientWatchId\":\"" + attempt.ClientWatchId
                    + "\",\"requestId\":\"" + attempt.Id + "\",\"requestSeq\":" +
                    attempt.RequestSeq.ToString(CultureInfo.InvariantCulture) + "}");
            };
        }
        return call;
    }

    // ====== Task 13 fix round 1 (I1): capability markers are mode-independent ======

    /// <summary>
    /// The shared per-install audit directory the REAL publish paths write into (the test
    /// process base directory - tests/bin, removed at cleanup).
    /// </summary>
    private static string TestAuditDir()
    {
        return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit");
    }

    /// <summary>Reflection invocation of a private parameterless method (the REAL publish/resolve paths).</summary>
    private static object Invoke(object target, string name)
    {
        Type type = target as Type;
        object instance = type == null ? target : null;
        if (type == null) type = target.GetType();
        MethodInfo method = type.GetMethod(name,
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (method == null) throw new MissingMethodException(type.FullName + "." + name);
        return method.Invoke(instance, null);
    }

    /// <summary>
    /// I1: the capability markers are a BUILD property, not a mode property. A Guard/Overlay
    /// process that starts in LEGACY mode (no v1 wire - a fresh device, an old service, a
    /// user-mode install) STILL publishes its marker through the REAL production path, so
    /// publishing a marker never waits for Watch mode and never enables Watch mode by itself.
    /// </summary>
    private static void Bundle_PublishesCapabilityMarkerInLegacyMode()
    {
        string auditDir = TestAuditDir();
        try { Directory.Delete(auditDir, true); } catch { }
        try
        {
            // Guard: a Legacy start (no wire) publishes through the REAL Main path order
            // (resolve -> load -> publish), writing <_appDir>\audit.
            ResetGuardWatchConsumer();
            GuardProgram.WatchCacheStoreOverride = new MemoryStore();
            GuardProgram.ResolveWatchBundleMode();
            Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Legacy,
                "a no-wire Legacy start resolved a mode other than Legacy");
            SetField(typeof(GuardProgram), "_appDir", AppDomain.CurrentDomain.BaseDirectory);
            Invoke(typeof(GuardProgram), "PublishWatchConsumerCapability");
            Expect(WatchV1ConsumerCapability.TryReadMarker(auditDir, WatchV1ConsumerCapability.GuardComponent),
                "a Legacy-mode Guard start did not publish its capability marker");
            GuardProgram.WatchCacheStoreOverride = null;

            // Overlay: the same Legacy start publishes through its REAL ctor path
            WatermarkForm form = NewOverlayForm();
            try
            {
                form.WatchCacheStoreOverride = new MemoryStore();
                Invoke(form, "ResolveWatchBundleMode");
                Expect(form.BundleMode == WatchV1BundleMode.Legacy,
                    "a no-wire Legacy Overlay start resolved a mode other than Legacy");
                Invoke(form, "PublishWatchConsumerCapability");
                Expect(WatchV1ConsumerCapability.TryReadMarker(auditDir, WatchV1ConsumerCapability.OverlayComponent),
                    "a Legacy-mode Overlay start did not publish its capability marker");
                // publishing a marker never flips the mode by itself (no wire exists yet)
                Expect(form.BundleMode == WatchV1BundleMode.Legacy,
                    "publishing the capability marker flipped the bundle mode");
            }
            finally
            {
                form.Dispose();
            }
        }
        finally
        {
            try { Directory.Delete(auditDir, true); } catch { }
        }
        Console.WriteLine("PASS Bundle_PublishesCapabilityMarkerInLegacyMode");
    }

    /// <summary>
    /// I1: the fresh-bundle activation order is acyclic. A FRESH device starts in Legacy
    /// mode and publishes both markers; only then can the Task 14 enablement flag let the
    /// Service gate pass (the flag is an INPUT here - the test never writes the production
    /// HKLM flag); the supervisor's first write is the verified identity-pending wire; the
    /// NEXT process start resolves Watch over that wire and consumes the baseline, then the
    /// ready wire. No step ever waits for a later step.
    /// </summary>
    private static void Bundle_FreshStartActivationOrderHasNoCircularWait()
    {
        string auditDir = TestAuditDir();
        try { Directory.Delete(auditDir, true); } catch { }
        try
        {
            // (1) FRESH device: no markers and no wire - even with the Task 14 flag
            // allowed, the Service gate cannot pass yet
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "the Watch gate passed before any consumer ever started");

            // (2) the FIRST Guard/Overlay starts run in LEGACY mode (no wire) and both
            // publish their markers through the REAL paths - mode-independent
            ResetGuardWatchConsumer();
            GuardProgram.WatchCacheStoreOverride = new MemoryStore();
            GuardProgram.ResolveWatchBundleMode();
            Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Legacy,
                "the fresh first start did not resolve Legacy mode");
            SetField(typeof(GuardProgram), "_appDir", AppDomain.CurrentDomain.BaseDirectory);
            Invoke(typeof(GuardProgram), "PublishWatchConsumerCapability");
            WatermarkForm form = NewOverlayForm();
            try
            {
                form.WatchCacheStoreOverride = new MemoryStore();
                Invoke(form, "ResolveWatchBundleMode");
                Expect(form.BundleMode == WatchV1BundleMode.Legacy,
                    "the fresh first Overlay start did not resolve Legacy mode");
                Invoke(form, "PublishWatchConsumerCapability");

                // (3) with the flag allowed (Task 14) the Service gate now passes over the
                // REALLY published markers - the supervisor starts here and its FIRST write
                // on the fresh device is the verified identity-pending baseline
                Expect(WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                    "the Watch gate did not pass after the real Legacy-mode publish + allowed flag");
                MemoryStore store = new MemoryStore();
                WritePendingWire(store, Ident("user-a", 1, 100, 5));

                // (4) the NEXT process start resolves Watch over the verified wire and
                // consumes the pending baseline locally (zero network requests)
                GuardProgram.WatchCacheStoreOverride = store;
                GuardProgram.ResolveWatchBundleMode();
                Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Watch,
                    "the next process start after the wire did not resolve Watch mode");
                Expect(GuardProgram.RunWatchPolicyTick(),
                    "the fresh Watch tick did not apply the pending baseline");
                Expect(GuardScreenshotPolicy() == "block",
                    "the pending baseline did not apply the SafeBaseline block");
                form.WatchCacheStoreOverride = store;
                Invoke(form, "ResolveWatchBundleMode");
                Expect(form.BundleMode == WatchV1BundleMode.Watch,
                    "the next Overlay start after the wire did not resolve Watch mode");

                // (5) convergence: the supervisor's ready wire applies to the Watch consumers
                WriteReadyWire(store, Ident("user-a", 1, 100, 5), "pol-a", 8,
                    "screenshot_policy=audit\npolicy_rev=8\n");
                Expect(GuardProgram.RunWatchPolicyTick(),
                    "the ready wire was not applied after the pending baseline");
                Expect(GuardScreenshotPolicy() == "audit",
                    "the ready wire did not replace the SafeBaseline policy");
            }
            finally
            {
                form.Dispose();
                GuardProgram.WatchCacheStoreOverride = null;
            }
        }
        finally
        {
            try { Directory.Delete(auditDir, true); } catch { }
        }
        Console.WriteLine("PASS Bundle_FreshStartActivationOrderHasNoCircularWait");
    }

    private static string WatchV1CorrelationSharedId(WatchV1TransportCall call)
    {
        string body = call.Body == null ? "" : Encoding.UTF8.GetString(call.Body);
        int index = body.IndexOf("\"clientWatchId\":\"", StringComparison.Ordinal);
        if (index < 0) return null;
        int start = index + "\"clientWatchId\":\"".Length;
        int end = body.IndexOf('"', start);
        if (end < 0) return null;
        return body.Substring(start, end - start);
    }

    // ============================== runner ==============================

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
                    Console.WriteLine("Usage: WatchV1GuardTests.exe [temp-root] [--suite <name>]");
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
        if (root != null)
            Console.WriteLine("Guard test bundle root (informational): " + root);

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
        Console.WriteLine("WATCH_V1_GUARD_TESTS=" + passed + " FAILURES=" + failed);
        for (int i = 0; i < TempDirs.Count; i++)
        {
            try { Directory.Delete(TempDirs[i], true); } catch { }
        }
        return failed == 0 ? 0 : 1;
    }
}
