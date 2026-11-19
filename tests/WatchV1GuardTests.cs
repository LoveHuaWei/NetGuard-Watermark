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
        tests.Add(new TestEntry("Storage_DefaultsUseUserStagingAndMachineVault", "Storage",
            Storage_DefaultsUseUserStagingAndMachineVault));
        tests.Add(new TestEntry("Storage_UserModeVaultFallsBackToStagingWithoutService", "Storage",
            Storage_UserModeVaultFallsBackToStagingWithoutService));
        tests.Add(new TestEntry("Storage_UserStagingResolverUsesTokenAndNeverSystemProfile", "Storage",
            Storage_UserStagingResolverUsesTokenAndNeverSystemProfile));
        tests.Add(new TestEntry("Storage_UserStagingDirsAreIsolatedAndDeduped", "Storage",
            Storage_UserStagingDirsAreIsolatedAndDeduped));
        tests.Add(new TestEntry("Storage_EvidenceRelativePathRejectsTraversalAndReparse", "Storage",
            Storage_EvidenceRelativePathRejectsTraversalAndReparse));
        tests.Add(new TestEntry("Storage_CopyNgsVerifiedPreservesConflictsAndRetries", "Storage",
            Storage_CopyNgsVerifiedPreservesConflictsAndRetries));
        // Task 3: ACL-first verified copies across volumes, the idempotent legacy
        // migration and the handle-based (delete-on-close) source deletion.
        tests.Add(new TestEntry("Storage_MoveStagedShotsCopiesVerifiedAcrossVolumesAndPreservesConflicts", "Storage",
            Storage_MoveStagedShotsCopiesVerifiedAcrossVolumesAndPreservesConflicts));
        tests.Add(new TestEntry("Storage_MigrationIsIdempotentAndRetriesAfterFailure", "Storage",
            Storage_MigrationIsIdempotentAndRetriesAfterFailure));
        tests.Add(new TestEntry("Storage_AclFailureKeepsEvidenceInStaging", "Storage",
            Storage_AclFailureKeepsEvidenceInStaging));
        tests.Add(new TestEntry("Storage_SourceDeletionIsHandleBasedAndPathStable", "Storage",
            Storage_SourceDeletionIsHandleBasedAndPathStable));
        // Task 13 (Watch v1): the Guard/Overlay local consumers and the full-bundle gate.
        tests.Add(new TestEntry("Guard_WatchModeNeverStartsIndependentPolicyHttp", "Bundle", Guard_WatchModeNeverStartsIndependentPolicyHttp));
        tests.Add(new TestEntry("Guard_LocalEventAppliesLatestVerifiedCache", "Bundle", Guard_LocalEventAppliesLatestVerifiedCache));
        tests.Add(new TestEntry("Overlay_HeartbeatCannotOverwriteWatchCache", "Bundle", Overlay_HeartbeatCannotOverwriteWatchCache));
        tests.Add(new TestEntry("Overlay_NonActiveSessionUsesSafeBaseline", "Bundle", Overlay_NonActiveSessionUsesSafeBaseline));
        tests.Add(new TestEntry("Overlay_AdaptiveScopePerfResetBySafeBaseline", "Bundle", Overlay_AdaptiveScopePerfResetBySafeBaseline));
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
        // Task 14 (Watch v1): the identity wire, the protocol-2 bundle gate and the downgrade flow.
        tests.Add(new TestEntry("Bundle_IdentityMismatchUsesSafeBaseline", "Bundle",
            Bundle_IdentityMismatchUsesSafeBaseline));
        tests.Add(new TestEntry("Rollout_RequiresIdentityWireCapableConsumersBeforeEnable", "Bundle",
            Rollout_RequiresIdentityWireCapableConsumersBeforeEnable));
        tests.Add(new TestEntry("Rollout_EnableRestartsWholeBundle", "Bundle",
            Rollout_EnableRestartsWholeBundle));
        tests.Add(new TestEntry("Rollout_DowngradeInvalidatesConsumerMarkers", "Bundle",
            Rollout_DowngradeInvalidatesConsumerMarkers));
        // Final close-out (D1/D1b regression lock, e562c1f): install.cmd's in-block echo text.
        tests.Add(new TestEntry("InstallCmd_EchoLinesInsideBlocksHaveNoRawCloseParen", "Bundle",
            InstallCmd_EchoLinesInsideBlocksHaveNoRawCloseParen));
        // Task 4: the delivery scripts aligned with the user-evidence storage model.
        tests.Add(new TestEntry("Install_UserModePrefersLocalAppDataAndAdminPathsRemainSecure", "Install",
            Install_UserModePrefersLocalAppDataAndAdminPathsRemainSecure));
        tests.Add(new TestEntry("Install_PreviousRootSavedForMigrationAndNoDefaultD", "Install",
            Install_PreviousRootSavedForMigrationAndNoDefaultD));
        tests.Add(new TestEntry("Install_BatchParenthesesAndEvidenceDocsStayConsistent", "Install",
            Install_BatchParenthesesAndEvidenceDocsStayConsistent));
        // Task 4 (Task 3 review Minor follow-up): the vault security ancestor chain check.
        tests.Add(new TestEntry("Storage_VaultSecuredRefusesJunctionAncestor", "Storage",
            Storage_VaultSecuredRefusesJunctionAncestor));
        // Final review Critical/Important/Minor fixes.
        tests.Add(new TestEntry("Storage_VaultSecurityIsRecheckedEveryRound", "Storage",
            Storage_VaultSecurityIsRecheckedEveryRound));
        tests.Add(new TestEntry("Storage_LegacyMigrationBacksOffAfterFailure", "Storage",
            Storage_LegacyMigrationBacksOffAfterFailure));
        tests.Add(new TestEntry("ScreenVault_UserLegacyMergeIsVerifiedAndIdempotent", "Storage",
            ScreenVault_UserLegacyMergeIsVerifiedAndIdempotent));
        // Final review Important (targeted re-check): the user-mode export fallback reaches
        // the HKCU MigrationSourcePath roots while staging is absent and the merge is blocked.
        tests.Add(new TestEntry("ScreenVault_UserModeExportFallbackReachesMigrationRoots", "Storage",
            ScreenVault_UserModeExportFallbackReachesMigrationRoots));
        // Final review (multi-root round): aggregation + per-root resolution while the
        // staging exists and the merge is permanently blocked.
        tests.Add(new TestEntry("ScreenVault_UserModeExportAggregatesBlockedMergeRoots", "Storage",
            ScreenVault_UserModeExportAggregatesBlockedMergeRoots));
        // Final review (compat patch): honest counting + exit codes + short-path tool calls.
        tests.Add(new TestEntry("ScreenVault_MultiRootExportCountingAndExitCodesStayHonest", "Storage",
            ScreenVault_MultiRootExportCountingAndExitCodesStayHonest));
        tests.Add(new TestEntry("Install_ParentTakeoverAndNormStayAligned", "Install",
            Install_ParentTakeoverAndNormStayAligned));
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
        // Task 14: the wire carries the plaintext identity; the fixture consumer resolves the
        // SAME local identity (the production consumer compares against the real session).
        WatchV1ConsumerIdentity.UsernameOverride = delegate
        {
            return WatchV1ConsumerIdentity.NormalizeUsername(identity.Username);
        };
        WatchV1ConsumerIdentity.SessionIdOverride = delegate { return identity.SessionId; };
        WatchV1CacheWriteResult result = NewWriter(store).WriteReady(
            policyId, rev, HashOf(policyId), kv, identity, "10.1.1.1", "watch");
        Expect(result == WatchV1CacheWriteResult.Written, "the fixture ready wire was rejected: " + result);
    }

    private static void WritePendingWire(IWatchV1PolicyCacheStore store, WatchV1Identity identity)
    {
        WatchV1ConsumerIdentity.UsernameOverride = delegate
        {
            return WatchV1ConsumerIdentity.NormalizeUsername(identity.Username);
        };
        WatchV1ConsumerIdentity.SessionIdOverride = delegate { return identity.SessionId; };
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

    private static void Storage_DefaultsUseUserStagingAndMachineVault()
    {
        string temp = Path.Combine(Path.GetTempPath(), "ng-storage-defaults-" + Guid.NewGuid().ToString("N"));
        string localAppData = Path.Combine(temp, "LocalAppData");
        string installRoot = Path.Combine(temp, "Install");
        Expect(NgStorage.StagingDirForUser(localAppData)
            == localAppData + "\\NetGuard\\Evidence\\Staging",
            "the per-user staging helper did not produce the exact NetGuard\\Evidence\\Staging path");
        Expect(NgStorage.StagingDir() == Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            + "\\NetGuard\\Evidence\\Staging",
            "the default staging directory did not move to the current user's LocalApplicationData");
        Expect(NgStorage.VaultDir() == Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            + "\\NetGuard\\Vault",
            "the long-term vault did not use CommonApplicationData\\NetGuard\\Vault");
        Expect(NgStorage.LegacyInstallStagingDir(installRoot) == installRoot + "\\data\\screens",
            "the legacy install staging helper changed the old install\\data\\screens location");
        Expect(NgStorage.LegacyInstallVaultDir(installRoot) == installRoot + "\\data\\Vault",
            "the legacy install vault helper changed the old install\\data\\Vault location");

        Expect(!NgStorage.IsUserModeInstall("admin", "user"),
            "a stale HKCU=user value overrode the authoritative HKLM admin mode");
        Expect(!NgStorage.IsUserModeInstall("Installed", "user"),
            "a stale HKCU=user value overrode the authoritative HKLM Installed marker");
        Expect(NgStorage.IsUserModeInstall(null, "user"),
            "HKCU=user did not select user mode when HKLM had no admin installation");
        Expect(NgStorage.IsUserModeInstall("", "USER"),
            "HKCU user-mode matching was not case-insensitive");
        Expect(!NgStorage.IsUserModeInstall(null, null)
            && !NgStorage.IsUserModeInstall("", "")
            && !NgStorage.IsUserModeInstall(null, "admin"),
            "missing or non-user install modes did not fail closed to admin mode");
        Console.WriteLine("PASS Storage_DefaultsUseUserStagingAndMachineVault");
    }

    private static void Storage_UserModeVaultFallsBackToStagingWithoutService()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-vault-" + Guid.NewGuid().ToString("N"));
        string staging = Path.Combine(root, "UserStaging");
        string vault = Path.Combine(root, "MachineVault");
        string legacyInstall = Path.Combine(root, "LegacyInstallVault");
        string legacy = Path.Combine(root, "LegacyVault");
        // Final review Important (定向复验): the explicit user-mode legacy roots for the
        // fallback core - data\screens first, then data\Vault, per root, in root order.
        string legacyUserRoot = Path.Combine(root, "LegacyUserRoot");
        string legacyUserScreens = Path.Combine(legacyUserRoot, "data\\screens");
        string legacyVaultRoot = Path.Combine(root, "LegacyVaultRoot");
        string legacyUserVault = Path.Combine(legacyVaultRoot, "data\\Vault");
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            Directory.CreateDirectory(staging);
            Directory.CreateDirectory(vault);
            Directory.CreateDirectory(legacyInstall);
            Directory.CreateDirectory(legacy);
            Directory.CreateDirectory(legacyUserScreens);
            Directory.CreateDirectory(legacyUserVault);

            // User mode: the existing current staging always wins.
            Expect(ScreenVault.VaultPath(true, staging, vault, legacyInstall, legacy,
                new string[] { legacyUserRoot }) == staging,
                "a no-service user-mode export did not return the current user's staging directory");

            // Staging not created yet: each root's data\screens wins before its data\Vault.
            Expect(ScreenVault.VaultPath(true, null, vault, legacyInstall, legacy,
                new string[] { legacyUserRoot }) == legacyUserScreens,
                "user mode did not fall back to the root's legacy data\\screens before staging exists");
            Expect(ScreenVault.VaultPath(true, null, vault, legacyInstall, legacy,
                new string[] { legacyVaultRoot }) == legacyUserVault,
                "user mode did not fall back to the root's legacy data\\Vault when data\\screens is absent");

            // Root order wins: the first root's screens shadows the second root's vault.
            Expect(ScreenVault.VaultPath(true, null, vault, legacyInstall, legacy,
                new string[] { legacyUserRoot, legacyVaultRoot }) == legacyUserScreens,
                "user mode did not prefer the first legacy root in order");

            // Trailing backslash and case-variant duplicates dedupe to a single resolution.
            Expect(ScreenVault.VaultPath(true, null, vault, legacyInstall, legacy,
                new string[] { legacyUserRoot + "\\", legacyUserRoot.ToUpper() }) == legacyUserScreens,
                "user mode did not normalize trailing backslashes and case-variant roots");

            // Only EXISTING directories qualify as fallbacks; the default stays the staging.
            Expect(ScreenVault.VaultPath(true, null, vault, legacyInstall, legacy,
                new string[] { Path.Combine(root, "DoesNotExist") }) == null,
                "user mode invented a root when neither staging nor a legacy root exists");
            Expect(ScreenVault.VaultPath(true, null, vault, null, legacy, null) == null,
                "user mode invented a root when no roots were supplied");

            Expect(ScreenVault.VaultPath(false, staging, vault, legacyInstall, legacy, null) == vault,
                "admin mode did not prefer the machine vault");
            Directory.Delete(vault, true);
            Expect(ScreenVault.VaultPath(false, staging, vault, legacyInstall, legacy, null) == legacyInstall,
                "admin mode lost the legacy install\\data\\Vault fallback");
            Directory.Delete(legacyInstall, true);
            Expect(ScreenVault.VaultPath(false, staging, vault, legacyInstall, legacy, null) == legacy,
                "admin mode lost the existing legacy vault fallback");
            Directory.Delete(legacy, true);
            Expect(ScreenVault.VaultPath(false, staging, vault, legacyInstall, legacy, null) == vault,
                "admin mode did not default to the machine vault when no vault directory exists yet");
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_UserModeVaultFallsBackToStagingWithoutService");
    }

    private static void ResetStorageServiceSeams()
    {
        WatermarkWindowsService.QueryUserTokenOverride = null;
        WatermarkWindowsService.UserLocalAppDataOverride = null;
        WatermarkWindowsService.CloseUserTokenOverride = null;
        WatermarkWindowsService.EnumerateUserSessionsOverride = null;
        WatermarkWindowsService.CopyFileOverride = null;
        WatermarkWindowsService.FileAttributesOverride = null;
        WatermarkWindowsService.EnsureVaultSecuredOverride = null;
        WatermarkWindowsService.DeleteSourceFileOverride = null;
        WatermarkWindowsService.SourcePinnedForDeleteOverride = null;
        WatermarkWindowsService.ClearMigrationSourcePathOverride = null;
        // Final review seams: vault readback/path overrides and the migration clock.
        // Existence-checked: during the RED phase these fields do not exist yet, and the
        // unrelated storage tests must not cascade-fail inside their finally blocks.
        SetFieldIfExists(typeof(WatermarkWindowsService), "VaultAclReadbackOverride", null);
        SetFieldIfExists(typeof(WatermarkWindowsService), "VaultHardenOverride", null);
        SetFieldIfExists(typeof(WatermarkWindowsService), "VaultDirPathOverride", null);
        SetFieldIfExists(typeof(WatermarkWindowsService), "LegacyMigrationNowOverride", null);
        SetFieldIfExists(typeof(WatermarkWindowsService), "_nextLegacyMigrationAttempt", DateTime.MinValue);
        SetFieldIfExists(typeof(ScreenVault), "UserModeInstallOverride", null);
        SetFieldIfExists(typeof(ScreenVault), "UserLegacyRootsOverride", null);
        SetFieldIfExists(typeof(ScreenVault), "UserLegacyMarkerClearOverride", null);
        SetFieldIfExists(typeof(ScreenVault), "StagingDirOverride", null);
        SetFieldIfExists(typeof(ScreenVault), "NowOverride", null);
        SetFieldIfExists(typeof(ScreenVault), "HkcuNetGuardValueOverride", null);
        SetFieldIfExists(typeof(ScreenVault), "_userLegacyMerged", false);
        SetFieldIfExists(typeof(ScreenVault), "_nextUserLegacyAttempt", DateTime.MinValue);
        SetFieldIfExists(typeof(ScreenVault), "UserLegacyMergeScans", 0);
        SetField(typeof(ScreenVault), "_root", "");   // RootDir caches the staging path (seam-aware since the export-fallback round)
        SetField(typeof(WatermarkWindowsService), "_legacyDataMigrated", false);
        SetField(typeof(WatermarkWindowsService), "_vaultAclOk", false);
    }

    /// <summary>SetField that silently skips a not-yet-implemented (RED phase) field.</summary>
    private static void SetFieldIfExists(Type type, string name, object value)
    {
        FieldInfo field = type.GetField(name,
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (field == null) return;
        field.SetValue(null, value);
    }

    /// <summary>Runs a cmd script and returns its combined stdout (compat-pattern smoke).</summary>
    private static string RunCaptureCommand(string scriptPath)
    {
        System.Diagnostics.ProcessStartInfo start = new System.Diagnostics.ProcessStartInfo();
        start.FileName = Environment.GetEnvironmentVariable("ComSpec");
        if (string.IsNullOrEmpty(start.FileName)) start.FileName = "cmd.exe";
        start.Arguments = "/c \"\"" + scriptPath + "\"\"";
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        using (System.Diagnostics.Process process = System.Diagnostics.Process.Start(start))
        {
            process.WaitForExit();
            return process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        }
    }

    private static void CreateJunction(string link, string target)
    {
        System.Diagnostics.ProcessStartInfo start = new System.Diagnostics.ProcessStartInfo();
        start.FileName = Environment.GetEnvironmentVariable("ComSpec");
        if (string.IsNullOrEmpty(start.FileName)) start.FileName = "cmd.exe";
        start.Arguments = "/c mklink /J \"" + link + "\" \"" + target + "\"";
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        using (System.Diagnostics.Process process = System.Diagnostics.Process.Start(start))
        {
            process.WaitForExit();
            string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
            Expect(process.ExitCode == 0, "could not create the temporary junction fixture: " + output);
        }
    }

    private static void Storage_UserStagingResolverUsesTokenAndNeverSystemProfile()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-resolver-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        IntPtr tokenB = new IntPtr(0x1234);
        IntPtr tokenNoProfile = new IntPtr(0x2345);
        List<IntPtr> closed = new List<IntPtr>();
        int resolverCalls = 0;
        try
        {
            string localB = Path.Combine(root, "UserB-Local");
            WatermarkWindowsService.QueryUserTokenOverride = delegate(uint sessionId)
            {
                if (sessionId == 7) return tokenB;
                if (sessionId == 9) return tokenNoProfile;
                return IntPtr.Zero;
            };
            WatermarkWindowsService.UserLocalAppDataOverride = delegate(IntPtr token)
            {
                resolverCalls++;
                if (token == tokenB) return localB;
                if (token == tokenNoProfile) return "";
                return null;
            };
            WatermarkWindowsService.CloseUserTokenOverride = delegate(IntPtr token) { closed.Add(token); };

            Expect(WatermarkWindowsService.GetUserStagingDir(7)
                == localB + "\\NetGuard\\Evidence\\Staging",
                "the session resolver did not map the WTS token to that user's LocalApplicationData");
            Expect(resolverCalls == 1 && closed.Count == 1 && closed[0] == tokenB,
                "the resolved user token was not closed exactly once");
            Expect(WatermarkWindowsService.GetUserStagingDir(8) == "" && resolverCalls == 1,
                "a token-query failure fell back to a process-local or constructed profile path");
            Expect(WatermarkWindowsService.GetUserStagingDir(9) == ""
                && resolverCalls == 2 && closed.Count == 2 && closed[1] == tokenNoProfile,
                "a profile-resolution failure did not skip the session and close its token");

            string vault = Path.Combine(root, "MachineVault");
            string logs = Path.Combine(root, "Logs");
            string backup = Path.Combine(root, "Backup");
            WatermarkWindowsService.EnsureDataDirs(root, vault, logs, backup);
            string systemStaging = Path.Combine(root,
                "systemprofile\\AppData\\Local\\NetGuard\\Evidence\\Staging");
            Expect(Directory.Exists(Path.Combine(root, "data")) && Directory.Exists(logs)
                && Directory.Exists(backup),
                "the service did not create its machine-scoped data/log/backup directories");
            // Task 3 (review Minor): first start must NEVER create an unhardened
            // machine vault - the vault is created AND hardened AND read back by
            // TryEnsureVaultSecured in a single call, and evidence only moves in
            // after that read-back succeeds.
            Expect(!Directory.Exists(vault),
                "EnsureDataDirs created the machine vault before ACL hardening (first-start junction window)");
            Expect(!Directory.Exists(systemStaging),
                "service directory setup created a systemprofile evidence staging directory");
            string serviceSource = File.ReadAllText(RepoFile("WatermarkService.cs"));
            Expect(serviceSource.IndexOf("NgStorage.StagingDir()", StringComparison.Ordinal) < 0,
                "the service still depends on process-local NgStorage.StagingDir()");
            Expect(serviceSource.IndexOf("Directory.CreateDirectory(vaultDir)", StringComparison.Ordinal) < 0,
                "EnsureDataDirs still creates the vault directory itself instead of leaving it to TryEnsureVaultSecured");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_UserStagingResolverUsesTokenAndNeverSystemProfile");
    }

    private static void Storage_UserStagingDirsAreIsolatedAndDeduped()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-sessions-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        int acquired = 0;
        int closed = 0;
        try
        {
            string localB = Path.Combine(root, "UserB");
            string localBDifferentCase = Path.Combine(root, "uSERb");
            string localC = Path.Combine(root, "UserC");
            WatermarkWindowsService.EnumerateUserSessionsOverride = delegate
            {
                return new uint[] { 10, 11, 12, 13 }; // active/disconnected ids are supplied by the existing WTS enumerator
            };
            WatermarkWindowsService.QueryUserTokenOverride = delegate(uint sessionId)
            {
                if (sessionId == 13) return IntPtr.Zero; // no logged-on token: skip, never fall back to SYSTEM
                acquired++;
                return new IntPtr((int)sessionId);
            };
            WatermarkWindowsService.UserLocalAppDataOverride = delegate(IntPtr token)
            {
                int session = token.ToInt32();
                if (session == 10) return localB;
                if (session == 11) return localBDifferentCase;
                if (session == 12) return localC;
                return null;
            };
            WatermarkWindowsService.CloseUserTokenOverride = delegate(IntPtr token) { closed++; };

            string stagingB = localB + "\\NetGuard\\Evidence\\Staging";
            string stagingC = localC + "\\NetGuard\\Evidence\\Staging";
            string[] dirs = WatermarkWindowsService.EnumerateUserStagingDirs();
            Expect(dirs.Length == 2
                && string.Equals(dirs[0], stagingB, StringComparison.OrdinalIgnoreCase)
                && string.Equals(dirs[1], stagingC, StringComparison.OrdinalIgnoreCase),
                "B/C staging directories were not isolated, or a case-variant B path was not deduped");
            Expect(acquired == 3 && closed == 3, "session enumeration leaked a user token");

            Directory.CreateDirectory(Path.Combine(stagingB, "2026\\11\\19"));
            Directory.CreateDirectory(Path.Combine(stagingC, "2026\\11\\19"));
            File.WriteAllText(Path.Combine(stagingB, "2026\\11\\19\\B.ngs"), "encrypted-B");
            File.WriteAllText(Path.Combine(stagingC, "2026\\11\\19\\C.ngs"), "encrypted-C");
            string vault = Path.Combine(root, "MachineVault");
            int aclChecks = 0;
            WatermarkWindowsService.EnsureVaultSecuredOverride = delegate(string path)
            {
                aclChecks++;
                return false;
            };
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 0 && aclChecks == 1
                && File.Exists(Path.Combine(stagingB, "2026\\11\\19\\B.ngs"))
                && File.Exists(Path.Combine(stagingC, "2026\\11\\19\\C.ngs")),
                "evidence was collected before machine-vault ACL hardening succeeded");
            WatermarkWindowsService.EnsureVaultSecuredOverride = delegate(string path)
            {
                aclChecks++;
                return true;
            };
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 2 && aclChecks == 2,
                "the ACL-failure retry did not collect evidence from BOTH real user staging directories");
            Expect(File.Exists(Path.Combine(vault, "2026\\11\\19\\B.ngs"))
                && File.Exists(Path.Combine(vault, "2026\\11\\19\\C.ngs")),
                "B/C evidence did not reach the machine vault");
            Expect(!File.Exists(Path.Combine(stagingB, "2026\\11\\19\\B.ngs"))
                && !File.Exists(Path.Combine(stagingC, "2026\\11\\19\\C.ngs")),
                "verified B/C source files were not removed after the vault move");
            Expect(acquired == closed, "B/C collection leaked a user token");
            Expect(!Directory.Exists(Path.Combine(root,
                "systemprofile\\AppData\\Local\\NetGuard\\Evidence\\Staging")),
                "B/C collection created or scanned a systemprofile staging directory");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_UserStagingDirsAreIsolatedAndDeduped");
    }

    private static void Storage_EvidenceRelativePathRejectsTraversalAndReparse()
    {
        Expect(WatermarkWindowsService.IsEvidenceRelativePath("2026\\11\\19\\NG_good.ngs"),
            "a valid yyyy\\MM\\dd\\*.ngs relative path was rejected");
        string[] invalid = new string[] {
            "", "2026\\11\\19.txt", "2026\\11\\19\\file.txt", "2026\\11\\19\\.ngs",
            "2026\\1\\19\\file.ngs", "2026\\02\\30\\file.ngs", "2026\\11\\19\\extra\\file.ngs",
            "..\\2026\\11\\19\\file.ngs", "2026\\11\\..\\file.ngs",
            "2026\\11\\19\\..\\file.ngs", "C:\\2026\\11\\19\\file.ngs",
            "\\\\server\\share\\2026\\11\\19\\file.ngs", "\\2026\\11\\19\\file.ngs",
            "2026/11/19/file.ngs", "2026\\11\\19\\file.ngs:stream",
            // Task 3 (review Minor): Windows reserved device names are never evidence
            // - a CON.ngs under a real date layout must stay where it is.
            "2026\\11\\19\\CON.ngs", "2026\\11\\19\\con.ngs", "2026\\11\\19\\PRN.ngs",
            "2026\\11\\19\\AUX.ngs", "2026\\11\\19\\NUL.ngs", "2026\\11\\19\\COM1.ngs",
            "2026\\11\\19\\lpt9.ngs", "2026\\11\\19\\COM..ngs"
        };
        for (int i = 0; i < invalid.Length; i++)
            Expect(!WatermarkWindowsService.IsEvidenceRelativePath(invalid[i]),
                "an unsafe or non-date evidence path was accepted: " + invalid[i]);

        string root = Path.Combine(Path.GetTempPath(), "ng-storage-reparse-" + Guid.NewGuid().ToString("N"));
        string junction = null;
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            string staging = Path.Combine(root, "Staging");
            string vault = Path.Combine(root, "Vault");
            string outside = Path.Combine(root, "Outside");
            Directory.CreateDirectory(Path.Combine(staging, "2026\\11\\19"));
            Directory.CreateDirectory(Path.Combine(staging, "2026\\11"));
            Directory.CreateDirectory(Path.Combine(outside, "2026\\11\\19"));
            File.WriteAllText(Path.Combine(staging, "2026\\11\\19\\good.ngs"), "good");
            File.WriteAllText(Path.Combine(outside, "2026\\11\\19\\outside.ngs"), "outside");
            junction = Path.Combine(staging, "2026\\11\\20");
            CreateJunction(junction, Path.Combine(outside, "2026\\11\\19"));

            Expect(WatermarkWindowsService.MoveStagedShotsFrom(staging, vault) == 1,
                "the safe staging walk did not move exactly the one non-linked evidence file");
            Expect(File.Exists(Path.Combine(vault, "2026\\11\\19\\good.ngs")),
                "the ordinary evidence file was not moved before/after rejecting the junction");
            Expect(File.Exists(Path.Combine(outside, "2026\\11\\19\\outside.ngs"))
                && !File.Exists(Path.Combine(vault, "2026\\11\\20\\outside.ngs")),
                "the staging walk followed a junction and collected an outside file");

            // Simulate a directory swapped to a reparse point AFTER the temporary copy.
            // The source must survive and the unverified destination must not be published.
            string raceDay = Path.Combine(staging, "2026\\11\\21");
            Directory.CreateDirectory(raceDay);
            string raceSource = Path.Combine(raceDay, "race.ngs");
            string raceDest = Path.Combine(vault, "2026\\11\\21\\race.ngs");
            File.WriteAllText(raceSource, "race-source");
            bool replaced = false;
            WatermarkWindowsService.CopyFileOverride = delegate(string source, string temp)
            {
                File.Copy(source, temp, false);
                replaced = true;
            };
            WatermarkWindowsService.FileAttributesOverride = delegate(string path)
            {
                if (replaced && string.Equals(path, raceDay, StringComparison.OrdinalIgnoreCase))
                    return FileAttributes.Directory | FileAttributes.ReparsePoint;
                return File.GetAttributes(path);
            };
            Expect(WatermarkWindowsService.MoveStagedShotsFrom(staging, vault) == 0
                && File.Exists(raceSource) && !File.Exists(raceDest),
                "a post-copy directory replacement was not rechecked before atomic publish/source deletion");
            Expect(Directory.GetFiles(root, "*.tmp", SearchOption.AllDirectories).Length == 0,
                "the reparse-race rejection left a temporary destination file");
        }
        finally
        {
            ResetStorageServiceSeams();
            if (junction != null) { try { Directory.Delete(junction); } catch { } }
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_EvidenceRelativePathRejectsTraversalAndReparse");
    }

    private static void Storage_CopyNgsVerifiedPreservesConflictsAndRetries()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-copy-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            string conflictSource = Path.Combine(root, "conflict-source.ngs");
            string conflictDest = Path.Combine(root, "conflict-dest.ngs");
            File.WriteAllText(conflictSource, "new-content");
            File.WriteAllText(conflictDest, "old-content");
            Expect(!WatermarkWindowsService.CopyNgsVerified(conflictSource, conflictDest),
                "a different-hash destination was overwritten or reported as a successful move");
            Expect(File.ReadAllText(conflictSource) == "new-content"
                && File.ReadAllText(conflictDest) == "old-content",
                "a name conflict did not preserve BOTH source and destination bytes");

            string sameSource = Path.Combine(root, "same-source.ngs");
            string sameDest = Path.Combine(root, "same-dest.ngs");
            File.WriteAllText(sameSource, "identical");
            File.WriteAllText(sameDest, "identical");
            Expect(WatermarkWindowsService.CopyNgsVerified(sameSource, sameDest)
                && !File.Exists(sameSource) && File.ReadAllText(sameDest) == "identical",
                "an identical existing destination did not allow safe source removal");

            string retrySource = Path.Combine(root, "retry-source.ngs");
            string retryDest = Path.Combine(root, "retry-dest.ngs");
            byte[] expected = new byte[] { 1, 2, 3, 4, 5 };
            File.WriteAllBytes(retrySource, expected);
            int copyCalls = 0;
            WatermarkWindowsService.CopyFileOverride = delegate(string source, string temp)
            {
                copyCalls++;
                File.Copy(source, temp, false);
                // Same length, different SHA256: verification MUST fail and preserve the source.
                File.WriteAllBytes(temp, new byte[] { 9, 9, 9, 9, 9 });
            };
            Expect(!WatermarkWindowsService.CopyNgsVerified(retrySource, retryDest),
                "a same-length corrupted temporary copy passed SHA256 verification");
            Expect(copyCalls == 1 && File.Exists(retrySource) && !File.Exists(retryDest),
                "an unverified copy deleted its source or published an unverified destination");
            Expect(Directory.GetFiles(root, "*.tmp", SearchOption.AllDirectories).Length == 0,
                "a failed verified copy left temporary files behind");

            WatermarkWindowsService.CopyFileOverride = null;
            Expect(WatermarkWindowsService.CopyNgsVerified(retrySource, retryDest),
                "the retry after a verification failure did not succeed");
            Expect(!File.Exists(retrySource) && File.Exists(retryDest),
                "the verified retry did not atomically publish and then remove the source");
            byte[] actual = File.ReadAllBytes(retryDest);
            Expect(actual.Length == expected.Length && Hex(actual) == Hex(expected),
                "the verified retry changed the evidence bytes");

            string targetRaceSource = Path.Combine(root, "target-race-source.ngs");
            string targetRaceDest = Path.Combine(root, "target-race-dest.ngs");
            File.WriteAllText(targetRaceSource, "incoming-evidence");
            WatermarkWindowsService.CopyFileOverride = delegate(string source, string temp)
            {
                File.Copy(source, temp, false);
                File.WriteAllText(targetRaceDest, "racing-destination");
            };
            Expect(!WatermarkWindowsService.CopyNgsVerified(targetRaceSource, targetRaceDest)
                && File.ReadAllText(targetRaceSource) == "incoming-evidence"
                && File.ReadAllText(targetRaceDest) == "racing-destination",
                "a destination created during copy was overwritten or caused source deletion");
            WatermarkWindowsService.CopyFileOverride = null;

            string deleteSource = Path.Combine(root, "delete-retry-source.ngs");
            string deleteDest = Path.Combine(root, "delete-retry-dest.ngs");
            File.WriteAllText(deleteSource, "delete-retry-evidence");
            int deleteAttempts = 0;
            WatermarkWindowsService.DeleteSourceFileOverride = delegate(string source)
            {
                deleteAttempts++;
                throw new IOException("simulated source lock");
            };
            Expect(!WatermarkWindowsService.CopyNgsVerified(deleteSource, deleteDest)
                && deleteAttempts == 1 && File.Exists(deleteSource) && File.Exists(deleteDest),
                "an atomic-publish/source-delete failure did not preserve the source for retry");
            WatermarkWindowsService.DeleteSourceFileOverride = null;
            Expect(WatermarkWindowsService.CopyNgsVerified(deleteSource, deleteDest)
                && !File.Exists(deleteSource) && File.Exists(deleteDest),
                "the existing-destination retry did not recheck the hash and idempotently remove the source");
            Expect(File.ReadAllText(deleteDest) == "delete-retry-evidence"
                && Directory.GetFiles(root, "*.tmp", SearchOption.AllDirectories).Length == 0,
                "the delete retry duplicated evidence or left temporary files");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_CopyNgsVerifiedPreservesConflictsAndRetries");
    }

    /// <summary>
    /// A writable directory on another volume (or null when every other drive is
    /// read-only/absent - the test then degrades to a same-volume run).
    /// </summary>
    private static string SecondVolumeTempDir(string firstVolumeRoot)
    {
        try
        {
            string first = Path.GetFullPath(firstVolumeRoot).Substring(0, 3);
            string[] drives = Environment.GetLogicalDrives();
            for (int i = 0; i < drives.Length; i++)
            {
                string drive = Path.GetFullPath(drives[i]);
                if (drive.Length < 3 || string.Equals(drive, first, StringComparison.OrdinalIgnoreCase)) continue;
                string candidate = Path.Combine(drive, "ng-task3-xvol-" + Guid.NewGuid().ToString("N"));
                try { Directory.CreateDirectory(candidate); return candidate; }
                catch { }
            }
        }
        catch { }
        return null;
    }

    private static int CountFiles(string root, string pattern)
    {
        return Directory.GetFiles(root, pattern, SearchOption.AllDirectories).Length;
    }

    /// <summary>
    /// Task 3 brief: the staged move must work across volumes (a temp copy in the
    /// destination directory, never a cross-volume rename), an identical existing
    /// destination allows source cleanup, a different-hash destination keeps BOTH
    /// files, no temporary files survive, and a self-migration (old root == new
    /// root, the ProgramData vault case) or a missing legacy root is a no-op
    /// success.
    /// </summary>
    private static void Storage_MoveStagedShotsCopiesVerifiedAcrossVolumesAndPreservesConflicts()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-xvol-" + Guid.NewGuid().ToString("N"));
        string secondVolume = null;
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            secondVolume = SecondVolumeTempDir(root);
            string stagingRoot = Path.Combine(root, "Staging");
            string vault = secondVolume != null
                ? Path.Combine(secondVolume, "Vault")
                : Path.Combine(root, "SameVolumeVault");
            if (secondVolume != null)
                Console.WriteLine("cross-volume: staging on " + Path.GetPathRoot(Path.GetFullPath(root))
                    + ", vault on " + Path.GetPathRoot(Path.GetFullPath(vault)));
            else
                Console.WriteLine("(no second writable volume: the cross-volume run degrades to same-volume)");

            Directory.CreateDirectory(Path.Combine(stagingRoot, "2026\\11\\19"));
            Directory.CreateDirectory(Path.Combine(vault, "2026\\11\\19"));
            File.WriteAllText(Path.Combine(stagingRoot, "2026\\11\\19\\NG_fresh.ngs"), "fresh-evidence");
            File.WriteAllText(Path.Combine(stagingRoot, "2026\\11\\19\\NG_dup.ngs"), "duplicate-evidence");
            File.WriteAllText(Path.Combine(vault, "2026\\11\\19\\NG_dup.ngs"), "duplicate-evidence");
            File.WriteAllText(Path.Combine(stagingRoot, "2026\\11\\19\\NG_conflict.ngs"), "conflict-new-content");
            File.WriteAllText(Path.Combine(vault, "2026\\11\\19\\NG_conflict.ngs"), "conflict-old-content");

            Expect(WatermarkWindowsService.MoveStagedShotsFrom(stagingRoot, vault) == 2,
                "the verified staging move did not count exactly the fresh copy plus the duplicate cleanup");
            Expect(File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_fresh.ngs")) == "fresh-evidence"
                && !File.Exists(Path.Combine(stagingRoot, "2026\\11\\19\\NG_fresh.ngs")),
                "the fresh evidence was not copied into the other-volume vault and removed from staging");
            Expect(!File.Exists(Path.Combine(stagingRoot, "2026\\11\\19\\NG_dup.ngs"))
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_dup.ngs")) == "duplicate-evidence",
                "an identical-hash destination did not allow safe duplicate source removal");
            Expect(File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_conflict.ngs")) == "conflict-old-content",
                "a different-hash destination was overwritten by the cross-volume move");
            Expect(File.Exists(Path.Combine(stagingRoot, "2026\\11\\19\\NG_conflict.ngs"))
                && File.ReadAllText(Path.Combine(stagingRoot, "2026\\11\\19\\NG_conflict.ngs")) == "conflict-new-content",
                "a conflicting source was deleted instead of being preserved for inspection");
            Expect(CountFiles(vault, "*.tmp") == 0 && CountFiles(stagingRoot, "*.tmp") == 0,
                "the cross-volume move left temporary files behind");

            // Self-migration (the old ProgramData vault IS the new machine vault):
            // a no-op that must report complete success without touching anything.
            int before = CountFiles(vault, "*.ngs");
            Expect((bool)Invoke(typeof(WatermarkWindowsService), "MoveNgsTree", vault, vault, "[self]"),
                "a self-migration (old root equal to the new machine vault) was not a reported success");
            Expect(CountFiles(vault, "*.ngs") == before,
                "a self-migration moved or lost vault files");
            // A missing legacy root is also a complete success.
            Expect((bool)Invoke(typeof(WatermarkWindowsService), "MoveNgsTree",
                Path.Combine(root, "DoesNotExist"), vault, "[missing]"),
                "a missing legacy root was not treated as a complete migration");
        }
        finally
        {
            ResetStorageServiceSeams();
            if (secondVolume != null) { try { Directory.Delete(secondVolume, true); } catch { } }
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_MoveStagedShotsCopiesVerifiedAcrossVolumesAndPreservesConflicts");
    }

    /// <summary>
    /// Task 3 brief: the legacy migration is idempotent and retries after failure.
    /// A round whose source deletions fail keeps every source, leaves the
    /// MigrationSourcePath marker and the migrated latch clear, and the next round
    /// re-verifies (never re-copies), finishes, clears the marker exactly once and
    /// sets the latch only on full success. Junctions inside a legacy root are
    /// never followed, non-evidence junk stays in place without blocking, empty
    /// date directories are cleaned safely and the old data roots are never
    /// deleted recursively.
    /// </summary>
    private static void Storage_MigrationIsIdempotentAndRetriesAfterFailure()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-migrate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        string junction = null;
        try
        {
            string vault = Path.Combine(root, "MachineVault");
            string currentInstall = Path.Combine(root, "CurrentInstall");
            string previousInstall = Path.Combine(root, "PreviousInstall");
            string legacyExeScreens = Path.Combine(root, "LegacyExe\\screens");
            string curScreensDay = Path.Combine(currentInstall, "data\\screens\\2026\\11\\18");
            string curVaultDay = Path.Combine(currentInstall, "data\\Vault\\2026\\11\\17");
            string prevScreensDay = Path.Combine(previousInstall, "data\\screens\\2026\\11\\16");
            string prevVaultDay = Path.Combine(previousInstall, "data\\Vault\\2026\\11\\15");
            string junkDay = Path.Combine(previousInstall, "data\\screens\\2026\\1\\6");
            Directory.CreateDirectory(curScreensDay);
            Directory.CreateDirectory(curVaultDay);
            Directory.CreateDirectory(prevScreensDay);
            Directory.CreateDirectory(prevVaultDay);
            Directory.CreateDirectory(legacyExeScreens + "\\2026\\11\\14");
            Directory.CreateDirectory(junkDay);
            File.WriteAllText(Path.Combine(curScreensDay, "NG_cur.ngs"), "cur-screens");
            File.WriteAllText(Path.Combine(curVaultDay, "NG_curv.ngs"), "cur-vault");
            File.WriteAllText(Path.Combine(prevScreensDay, "NG_prev.ngs"), "prev-screens");
            File.WriteAllText(Path.Combine(prevVaultDay, "NG_prevv.ngs"), "prev-vault");
            File.WriteAllText(Path.Combine(legacyExeScreens, "2026\\11\\14\\NG_exe.ngs"), "exe-screens");
            // Non-evidence junk (a 1-digit month is not a legal evidence layout):
            // rejected by name, left in place, never blocking the migration.
            File.WriteAllText(Path.Combine(junkDay, "junk.ngs"), "junk");

            // A junction planted inside a legacy root must never be followed.
            string decoyDay = Path.Combine(root, "Decoy\\2026\\11\\13");
            Directory.CreateDirectory(decoyDay);
            File.WriteAllText(Path.Combine(decoyDay, "NG_decoy.ngs"), "decoy");
            junction = Path.Combine(legacyExeScreens, "2026\\11\\13");
            CreateJunction(junction, decoyDay);

            WatermarkWindowsService.EnsureVaultSecuredOverride = delegate(string path) { return true; };
            int cleared = 0;
            WatermarkWindowsService.ClearMigrationSourcePathOverride = delegate { cleared++; };

            // Round 1: every source deletion fails (simulated locked sources). The
            // round must stay incomplete: no latch, no marker clear, every source
            // preserved, every destination already verified.
            int deleteAttempts = 0;
            WatermarkWindowsService.DeleteSourceFileOverride = delegate(string source)
            {
                deleteAttempts++;
                throw new IOException("simulated locked source");
            };
            Expect(!WatermarkWindowsService.TryCompleteLegacyMigration(vault, legacyExeScreens,
                currentInstall, previousInstall, vault),
                "a migration round with failing source deletions reported complete success");
            Expect(deleteAttempts == 5,
                "the locked round did not attempt every legacy evidence file exactly once: " + deleteAttempts);
            Expect(!(bool)Field(typeof(WatermarkWindowsService), "_legacyDataMigrated"),
                "the migrated latch was set before the migration fully succeeded");
            Expect(cleared == 0,
                "MigrationSourcePath was cleared before the migration fully succeeded");
            Expect(File.Exists(Path.Combine(curScreensDay, "NG_cur.ngs"))
                && File.Exists(Path.Combine(curVaultDay, "NG_curv.ngs"))
                && File.Exists(Path.Combine(prevScreensDay, "NG_prev.ngs"))
                && File.Exists(Path.Combine(prevVaultDay, "NG_prevv.ngs"))
                && File.Exists(Path.Combine(legacyExeScreens, "2026\\11\\14\\NG_exe.ngs")),
                "a failed round lost a legacy source file");
            Expect(File.ReadAllText(Path.Combine(vault, "2026\\11\\18\\NG_cur.ngs")) == "cur-screens"
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\17\\NG_curv.ngs")) == "cur-vault"
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\16\\NG_prev.ngs")) == "prev-screens"
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\15\\NG_prevv.ngs")) == "prev-vault"
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\14\\NG_exe.ngs")) == "exe-screens",
                "a failed round did not publish the verified destination copies");
            Expect(CountFiles(vault, "*.tmp") == 0, "the failed round left temporary files in the vault");

            // Round 2: the locks are gone. The retry re-verifies (never re-copies),
            // finishes idempotently with exactly one vault copy per shot, clears the
            // marker exactly once and sets the latch.
            WatermarkWindowsService.DeleteSourceFileOverride = null;
            Expect(WatermarkWindowsService.TryCompleteLegacyMigration(vault, legacyExeScreens,
                currentInstall, previousInstall, vault),
                "the retry round did not complete the migration");
            Expect(!File.Exists(Path.Combine(curScreensDay, "NG_cur.ngs"))
                && !File.Exists(Path.Combine(curVaultDay, "NG_curv.ngs"))
                && !File.Exists(Path.Combine(prevScreensDay, "NG_prev.ngs"))
                && !File.Exists(Path.Combine(prevVaultDay, "NG_prevv.ngs"))
                && !File.Exists(Path.Combine(legacyExeScreens, "2026\\11\\14\\NG_exe.ngs")),
                "the retry round did not remove the verified sources");
            Expect(CountFiles(vault, "*.ngs") == 5,
                "the retry duplicated evidence or published unexpected content");
            Expect(cleared == 1,
                "MigrationSourcePath was not cleared exactly once after the full success");
            Expect((bool)Field(typeof(WatermarkWindowsService), "_legacyDataMigrated"),
                "the migrated latch was not set after the full success");
            Expect(File.ReadAllText(Path.Combine(decoyDay, "NG_decoy.ngs")) == "decoy"
                && !File.Exists(Path.Combine(vault, "2026\\11\\13\\NG_decoy.ngs")),
                "the migration followed a junction planted inside a legacy root");
            Expect(File.Exists(Path.Combine(junkDay, "junk.ngs")),
                "the migration deleted non-evidence junk instead of leaving it for inspection");
            Expect(Directory.Exists(Path.Combine(previousInstall, "data\\screens"))
                && Directory.Exists(Path.Combine(previousInstall, "data")),
                "the migration recursively deleted the previous install data root");
            Expect(!Directory.Exists(prevScreensDay) && !Directory.Exists(Path.Combine(legacyExeScreens, "2026\\11\\14")),
                "the migration did not clean the emptied date directories");

            // Round 3: the latch makes it an immediate idempotent no-op.
            Expect(WatermarkWindowsService.TryCompleteLegacyMigration(vault, legacyExeScreens,
                currentInstall, previousInstall, vault) && cleared == 1,
                "a second complete round was not an idempotent no-op");
        }
        finally
        {
            ResetStorageServiceSeams();
            if (junction != null) { try { Directory.Delete(junction); } catch { } }
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_MigrationIsIdempotentAndRetriesAfterFailure");
    }

    /// <summary>
    /// Task 3 brief: while the machine-vault ACL read-back fails, evidence stays in
    /// staging and in the legacy roots, the migration latch and the
    /// MigrationSourcePath marker stay set, and the vault directory is not even
    /// created unhardened. Once the read-back succeeds the same paths collect and
    /// complete the migration.
    /// </summary>
    private static void Storage_AclFailureKeepsEvidenceInStaging()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            string vault = Path.Combine(root, "MachineVault");
            string staging = Path.Combine(root, "User21\\NetGuard\\Evidence\\Staging");
            string currentInstall = Path.Combine(root, "CurrentInstall");
            string previousInstall = Path.Combine(root, "PreviousInstall");
            string legacyExeScreens = Path.Combine(root, "LegacyExe\\screens");
            Directory.CreateDirectory(Path.Combine(staging, "2026\\11\\19"));
            Directory.CreateDirectory(Path.Combine(legacyExeScreens, "2026\\11\\19"));
            File.WriteAllText(Path.Combine(staging, "2026\\11\\19\\NG_stage.ngs"), "staged");
            File.WriteAllText(Path.Combine(legacyExeScreens, "2026\\11\\19\\NG_legacy.ngs"), "legacy");

            int cleared = 0;
            WatermarkWindowsService.ClearMigrationSourcePathOverride = delegate { cleared++; };
            WatermarkWindowsService.EnumerateUserSessionsOverride = delegate { return new uint[] { 21 }; };
            WatermarkWindowsService.QueryUserTokenOverride = delegate(uint sessionId) { return new IntPtr(21); };
            WatermarkWindowsService.UserLocalAppDataOverride = delegate(IntPtr token) { return Path.Combine(root, "User21"); };
            WatermarkWindowsService.CloseUserTokenOverride = delegate(IntPtr token) { };

            int aclChecks = 0;
            WatermarkWindowsService.EnsureVaultSecuredOverride = delegate(string path) { aclChecks++; return false; };
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 0 && aclChecks == 1,
                "staged evidence was collected before the machine-vault ACL read-back succeeded");
            Expect(!WatermarkWindowsService.TryCompleteLegacyMigration(vault, legacyExeScreens,
                currentInstall, previousInstall, vault) && aclChecks == 2,
                "legacy evidence migrated before the machine-vault ACL read-back succeeded");
            Expect(!Directory.Exists(vault),
                "an ACL-failing round created the machine vault directory unhardened");
            Expect(File.Exists(Path.Combine(staging, "2026\\11\\19\\NG_stage.ngs"))
                && File.Exists(Path.Combine(legacyExeScreens, "2026\\11\\19\\NG_legacy.ngs")),
                "an ACL-failing round lost a source file");
            Expect(cleared == 0 && !(bool)Field(typeof(WatermarkWindowsService), "_legacyDataMigrated"),
                "an ACL-failing round cleared the migration marker or set the latch");

            WatermarkWindowsService.EnsureVaultSecuredOverride = delegate(string path) { aclChecks++; return true; };
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 1 && aclChecks == 3,
                "the ACL-success retry did not collect the staged evidence");
            Expect(WatermarkWindowsService.TryCompleteLegacyMigration(vault, legacyExeScreens,
                currentInstall, previousInstall, vault) && aclChecks == 4,
                "the ACL-success retry did not complete the legacy migration");
            Expect(File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_stage.ngs")) == "staged"
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_legacy.ngs")) == "legacy",
                "the ACL-success retry did not land the evidence in the vault");
            Expect(!File.Exists(Path.Combine(staging, "2026\\11\\19\\NG_stage.ngs"))
                && !File.Exists(Path.Combine(legacyExeScreens, "2026\\11\\19\\NG_legacy.ngs")),
                "the ACL-success retry left sources behind");
            Expect(cleared == 1,
                "MigrationSourcePath was not cleared exactly once after the successful round");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_AclFailureKeepsEvidenceInStaging");
    }

    /// <summary>
    /// Task 3 (review Minor): the final source deletion is handle-based. A source
    /// held open by another process makes the verified move fail without losing or
    /// duplicating anything, and the retry after release is idempotent. While the
    /// delete-on-close pin is held, the parent directory physically cannot be
    /// replaced by a junction, and the deletion lands on the pinned file even when
    /// the path chain turns hostile right after the pin.
    /// </summary>
    private static void Storage_SourceDeletionIsHandleBasedAndPathStable()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-pin-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            // (1) Copy phase locked: nothing is copied, nothing published.
            string lockedSource = Path.Combine(root, "locked.ngs");
            string lockedDest = Path.Combine(root, "locked-dest.ngs");
            File.WriteAllText(lockedSource, "locked-evidence");
            using (FileStream hold = new FileStream(lockedSource, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Expect(!WatermarkWindowsService.CopyNgsVerified(lockedSource, lockedDest) && !File.Exists(lockedDest),
                    "a source locked by another process was copied or published");
            }
            Expect(File.Exists(lockedSource), "the locked round lost the source");
            Expect(WatermarkWindowsService.CopyNgsVerified(lockedSource, lockedDest) && !File.Exists(lockedSource),
                "the retry after the lock was released did not complete the verified move");
            Expect(File.ReadAllText(lockedDest) == "locked-evidence" && CountFiles(root, "*.tmp") == 0,
                "the retry duplicated evidence or left temporary files");

            // (2) Deletion phase locked: the destination is already verified, the
            // pinned deletion must fail and preserve BOTH files for a retry.
            string delSource = Path.Combine(root, "del.ngs");
            string delDest = Path.Combine(root, "del-dest.ngs");
            File.WriteAllText(delSource, "del-evidence");
            File.WriteAllText(delDest, "del-evidence");
            using (FileStream hold = new FileStream(delSource, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Expect(!WatermarkWindowsService.CopyNgsVerified(delSource, delDest),
                    "a locked source deletion was reported as complete");
            }
            Expect(File.Exists(delSource) && File.ReadAllText(delDest) == "del-evidence",
                "the locked deletion round lost a file");
            Expect(WatermarkWindowsService.CopyNgsVerified(delSource, delDest) && !File.Exists(delSource),
                "the deletion retry was not idempotent after the lock was released");
            Expect(File.ReadAllText(delDest) == "del-evidence", "the deletion retry changed the evidence bytes");

            // (3) Pin stability: while the delete-on-close pin is held, the parent
            // directory cannot be renamed (so no junction can replace it), and the
            // deletion lands on the pinned source even when the chain reports a
            // reparse point right after the pin opened.
            string pinRoot = Path.Combine(root, "PinStaging");
            string pinDay = Path.Combine(pinRoot, "2026\\11\\19");
            Directory.CreateDirectory(pinDay);
            string pinSource = Path.Combine(pinDay, "NG_pin.ngs");
            string pinVault = Path.Combine(root, "PinVault");
            File.WriteAllText(pinSource, "pin-evidence");
            int pinCalls = 0;
            bool parentMoveBlocked = false;
            WatermarkWindowsService.SourcePinnedForDeleteOverride = delegate(string source)
            {
                pinCalls++;
                try { Directory.Move(pinDay, pinDay + "-moved"); }
                catch (Exception) { parentMoveBlocked = true; }
                // From now on the day directory REPORTS as a junction (the swap a
                // racing attacker would make after the pin).
                WatermarkWindowsService.FileAttributesOverride = delegate(string path)
                {
                    if (string.Equals(path, pinDay, StringComparison.OrdinalIgnoreCase))
                        return FileAttributes.Directory | FileAttributes.ReparsePoint;
                    return File.GetAttributes(path);
                };
            };
            Expect(WatermarkWindowsService.MoveStagedShotsFrom(pinRoot, pinVault) == 1,
                "the pinned verified move did not complete");
            Expect(pinCalls == 1,
                "the source was not deleted through the delete-on-close pin");
            Expect(parentMoveBlocked,
                "the parent directory could still be replaced while the source pin was held");
            Expect(!File.Exists(pinSource)
                && File.ReadAllText(Path.Combine(pinVault, "2026\\11\\19\\NG_pin.ngs")) == "pin-evidence",
                "the deletion was not executed on the pinned source file");
            Expect(Directory.Exists(pinDay),
                "the pinned round disturbed or followed the parent directory");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_SourceDeletionIsHandleBasedAndPathStable");
    }

    /// <summary>
    /// A fixture root under which directory creation through a REAL junction works.
    /// Some Windows 11 builds block creating directories through a junction whose
    /// tree lives under the user's Temp folder - the fixture would silently refuse
    /// to create into the junction target and turn the junction-ancestor test into
    /// a false pass. The probe verifies an actual create-through-junction before
    /// returning the candidate root (the caller registers it in TempDirs).
    /// </summary>
    private static string JunctionCapableRoot()
    {
        List<string> candidates = new List<string>();
        candidates.Add(Path.GetTempPath());
        try
        {
            string tempRoot = Path.GetPathRoot(Path.GetFullPath(Path.GetTempPath()));
            string[] drives = Environment.GetLogicalDrives();
            for (int i = 0; i < drives.Length; i++)
            {
                try
                {
                    string root = Path.GetPathRoot(Path.GetFullPath(drives[i]));
                    if (!string.Equals(root, tempRoot, StringComparison.OrdinalIgnoreCase)) candidates.Add(root);
                }
                catch { }
            }
        }
        catch { }
        for (int i = 0; i < candidates.Count; i++)
        {
            string root = null;
            try { root = Path.Combine(candidates[i], "ng-task4-jcap-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root); }
            catch { continue; }
            string target = Path.Combine(root, "Target");
            string link = Path.Combine(Path.Combine(root, "LinkParent"), "Link");
            try
            {
                Directory.CreateDirectory(target);
                Directory.CreateDirectory(Path.GetDirectoryName(link));
                CreateJunction(link, target);
                Directory.CreateDirectory(Path.Combine(link, "Inside"));
                if (Directory.Exists(Path.Combine(target, "Inside"))) return root;
            }
            catch { }
            finally
            {
                try { if (Directory.Exists(link)) Directory.Delete(link); } catch { }
                try { Directory.Delete(root, true); } catch { }
            }
        }
        throw new Exception("no writable root allows directory creation through a junction (cannot test the junction ancestor scenario)");
    }

    /// <summary>
    /// Task 4 (Task 3 review Minor follow-up): TryEnsureVaultSecured must reparse-check
    /// EVERY component of the vault path - the drive root, every ancestor and the leaf
    /// itself - BEFORE anything is created or hardened. A REAL junction planted at an
    /// ANCESTOR (the classic C:\ProgramData\NetGuard pre-placement) must leave the vault
    /// unsecurable: nothing is created inside the junction target, the gated staged
    /// collection and the legacy migration move nothing (every source stays in place,
    /// the latch and the marker stay clear), a junction at the LEAF alone is refused
    /// as well, and a clean chain is still allowed to create the vault.
    /// </summary>
    private static void Storage_VaultSecuredRefusesJunctionAncestor()
    {
        string root = JunctionCapableRoot();
        TempDirs.Add(root);
        string ancestorJunction = null;
        string leafJunction = null;
        try
        {
            ResetStorageServiceSeams();

            // (1) A REAL junction at an ANCESTOR of the vault: the vault path is
            // <root>\ProgramData\NetGuard\Vault and the attacker pre-created
            // <root>\ProgramData\NetGuard as a junction into <root>\AttackerHome.
            string programData = Path.Combine(root, "ProgramData");
            string attackerHome = Path.Combine(root, "AttackerHome");
            string vault = Path.Combine(programData, "NetGuard\\Vault");
            Directory.CreateDirectory(attackerHome);
            File.WriteAllText(Path.Combine(attackerHome, "attacker-marker.txt"), "attacker");
            Directory.CreateDirectory(programData);
            ancestorJunction = Path.Combine(programData, "NetGuard");
            CreateJunction(ancestorJunction, attackerHome);

            object refused = Invoke(typeof(WatermarkWindowsService), "TryEnsureVaultSecured", vault);
            Expect(!(bool)refused,
                "TryEnsureVaultSecured secured a vault whose ancestor is a junction (only the leaf was checked)");
            Expect(!Directory.Exists(Path.Combine(attackerHome, "Vault")),
                "the vault was created inside the attacker's junction target instead of refusing");
            Expect(!(bool)Field(typeof(WatermarkWindowsService), "_vaultAclOk"),
                "the vault ACL latch was set while an ancestor junction was in place");
            Expect(File.ReadAllText(Path.Combine(attackerHome, "attacker-marker.txt")) == "attacker",
                "the attacker junction target was disturbed by the securing attempt");

            // No staged evidence moves into the unsecurable vault (the gated
            // MoveStagedShots path): sources stay put.
            string staging = Path.Combine(root, "UserA");
            Directory.CreateDirectory(Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19"));
            File.WriteAllText(Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19\\NG_keep.ngs"), "keep-me");
            WatermarkWindowsService.EnumerateUserSessionsOverride = delegate { return new uint[] { 31 }; };
            WatermarkWindowsService.QueryUserTokenOverride = delegate(uint sessionId) { return new IntPtr(31); };
            WatermarkWindowsService.UserLocalAppDataOverride = delegate(IntPtr token) { return staging; };
            WatermarkWindowsService.CloseUserTokenOverride = delegate(IntPtr token) { };
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 0,
                "staged evidence was collected into a vault whose ancestor is a junction");
            Expect(File.ReadAllText(Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19\\NG_keep.ngs")) == "keep-me"
                && !File.Exists(Path.Combine(attackerHome, "Vault\\2026\\11\\19\\NG_keep.ngs")),
                "the staged evidence was moved or lost while the vault was unsecurable");

            // The legacy migration refuses the same way and keeps the marker set.
            int cleared = 0;
            WatermarkWindowsService.ClearMigrationSourcePathOverride = delegate { cleared++; };
            string legacyScreens = Path.Combine(root, "LegacyInstall\\data\\screens");
            Directory.CreateDirectory(Path.Combine(legacyScreens, "2026\\11\\18"));
            File.WriteAllText(Path.Combine(legacyScreens, "2026\\11\\18\\NG_old.ngs"), "old-evidence");
            Expect(!WatermarkWindowsService.TryCompleteLegacyMigration(vault,
                Path.Combine(root, "LegacyExe\\screens"), Path.Combine(root, "LegacyInstall"),
                Path.Combine(root, "PrevInstall"), vault),
                "the legacy migration completed into a vault whose ancestor is a junction");
            Expect(cleared == 0 && File.Exists(Path.Combine(legacyScreens, "2026\\11\\18\\NG_old.ngs")),
                "the legacy migration lost a source or cleared the marker while the vault was unsecurable");

            // (2) A junction at the LEAF itself is also refused: the hardening must
            // never land on the junction target even when only the leaf is hostile.
            Directory.Delete(ancestorJunction);   // removes the junction link only
            ancestorJunction = null;
            string vaultParent = Path.Combine(programData, "NetGuard");
            Directory.CreateDirectory(vaultParent);
            leafJunction = vault;
            CreateJunction(leafJunction, attackerHome);
            refused = Invoke(typeof(WatermarkWindowsService), "TryEnsureVaultSecured", vault);
            Expect(!(bool)refused, "TryEnsureVaultSecured accepted a vault leaf that is a junction");
            Expect(File.ReadAllText(Path.Combine(attackerHome, "attacker-marker.txt")) == "attacker"
                && !Directory.Exists(Path.Combine(attackerHome, "Vault")),
                "the leaf-junction target was hardened, created into or otherwise disturbed");
            Directory.Delete(leafJunction);
            leafJunction = null;

            // (3) Control: with the chain clean the same call still creates the vault
            // (the ancestor check must not become a blanket refusal). The owner/DACL
            // read-back is seam-simulated OK so the non-elevated test process can pass
            // the final-review parent takeover step.
            WatermarkWindowsService.VaultAclCheckDelegate aclOk = delegate(string path) { return true; };
            SetField(typeof(WatermarkWindowsService), "VaultAclReadbackOverride", aclOk);
            Invoke(typeof(WatermarkWindowsService), "TryEnsureVaultSecured", vault);
            Expect(Directory.Exists(vault),
                "a clean vault path chain was refused (the ancestor check became a blanket no)");
        }
        finally
        {
            ResetStorageServiceSeams();
            if (ancestorJunction != null) { try { Directory.Delete(ancestorJunction); } catch { } }
            if (leafJunction != null) { try { Directory.Delete(leafJunction); } catch { } }
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_VaultSecuredRefusesJunctionAncestor");
    }

    /// <summary>
    /// Final review Critical: the vault security check is re-evaluated EVERY round -
    /// no one-shot _vaultAclOk latch, the ProgramData\NetGuard parent is taken over
    /// before the vault is created, and a vault replaced by a junction (or a
    /// degraded owner/DACL read-back) after a previously secured round must refuse
    /// collection AND pruning without touching the replaced location.
    /// </summary>
    private static void Storage_VaultSecurityIsRecheckedEveryRound()
    {
        string serviceSource = File.ReadAllText(RepoFile("WatermarkService.cs"));
        // (1) The one-shot latch fast-path must be gone; every entry re-verifies.
        Expect(serviceSource.IndexOf("if (_vaultAclOk) return true;", StringComparison.Ordinal) < 0,
            "TryEnsureVaultSecured still trusts the one-shot _vaultAclOk latch instead of re-verifying every round");
        // (2) The parent takeover runs BEFORE the vault directory is created.
        int parentTakeoverAt = serviceSource.IndexOf("if (!TrySecureVaultParent(vault))", StringComparison.Ordinal);
        int vaultCreateAt = serviceSource.IndexOf("Directory.CreateDirectory(vault)", StringComparison.Ordinal);
        Expect(parentTakeoverAt >= 0 && vaultCreateAt > parentTakeoverAt,
            "the vault parent (ProgramData\\NetGuard) is not taken over before the vault directory is created");
        // (3) Prune (deletion!), auto-sync upload and forensic fetch upload are all gated
        // on the security check BEFORE they touch vault files.
        string pruneSection = ScriptSection(serviceSource, "private static void PruneVault()", "private static void DeleteShotSyncMarker");
        Expect(pruneSection.IndexOf("TryEnsureVaultSecured", StringComparison.Ordinal) >= 0
            && pruneSection.IndexOf("TryEnsureVaultSecured", StringComparison.Ordinal)
                < pruneSection.IndexOf("GetFiles(vault", StringComparison.Ordinal),
            "PruneVault deletes vault files without the per-round security gate running first");
        string syncSection = ScriptSection(serviceSource, "private void AutoShotSyncTick()", "private static string JsonEscLocal");
        Expect(syncSection.IndexOf("TryEnsureVaultSecured", StringComparison.Ordinal) >= 0
            && syncSection.IndexOf("TryEnsureVaultSecured", StringComparison.Ordinal)
                < syncSection.IndexOf("FindNextUnsyncedShot", StringComparison.Ordinal),
            "AutoShotSyncTick uploads vault files without the per-round security gate running first");
        string fetchSection = ScriptSection(serviceSource, "private void ForensicFetchTick()", "private static string FindNextUnsyncedShot");
        Expect(fetchSection.IndexOf("TryEnsureVaultSecured", StringComparison.Ordinal) >= 0
            && fetchSection.IndexOf("TryEnsureVaultSecured", StringComparison.Ordinal)
                < fetchSection.IndexOf("File.ReadAllBytes", StringComparison.Ordinal),
            "ForensicFetchTick uploads vault files without the per-round security gate running first");

        // (4) REAL directories: a secured round collects into the real vault, then a
        // degraded owner/DACL read-back and a junction-replaced vault must both refuse.
        string root = JunctionCapableRoot();
        TempDirs.Add(root);
        string vaultJunction = null;
        try
        {
            ResetStorageServiceSeams();
            string programData = Path.Combine(root, "ProgramData");
            string netGuard = Path.Combine(programData, "NetGuard");
            string vault = Path.Combine(netGuard, "Vault");
            string attackerHome = Path.Combine(root, "AttackerHome");
            Directory.CreateDirectory(programData);
            Directory.CreateDirectory(attackerHome);
            File.WriteAllText(Path.Combine(attackerHome, "attacker-marker.txt"), "attacker");
            string staging = Path.Combine(root, "StagingUser");
            Directory.CreateDirectory(Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19"));
            WatermarkWindowsService.EnumerateUserSessionsOverride = delegate { return new uint[] { 41 }; };
            WatermarkWindowsService.QueryUserTokenOverride = delegate(uint sessionId) { return new IntPtr(41); };
            WatermarkWindowsService.UserLocalAppDataOverride = delegate(IntPtr token) { return staging; };
            WatermarkWindowsService.CloseUserTokenOverride = delegate(IntPtr token) { };
            WatermarkWindowsService.VaultAclCheckDelegate aclOk = delegate(string path) { return true; };
            SetField(typeof(WatermarkWindowsService), "VaultAclReadbackOverride", aclOk);

            // Round 1: ACL read-back simulated OK, chain checks REAL - collection works.
            string fileOne = Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19\\NG_one.ngs");
            File.WriteAllText(fileOne, "evidence-one");
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 1
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_one.ngs")) == "evidence-one",
                "the secured round did not verified-collect the staged evidence into the vault");
            Expect((bool)Field(typeof(WatermarkWindowsService), "_vaultAclOk"),
                "the vault latch was not set by the secured round");

            // Round 2: owner/DACL read-back degraded (owner changed) - the failing
            // read-back must trigger a re-harden attempt (seam-counted; the real ACL
            // write is delegated because a non-privileged process cannot set
            // owner=SYSTEM and a partial real write would lock the fixture away) and
            // the round must refuse collection, preserving the source.
            WatermarkWindowsService.VaultAclCheckDelegate aclBad = delegate(string path) { return false; };
            SetField(typeof(WatermarkWindowsService), "VaultAclReadbackOverride", aclBad);
            int hardenAttempts = 0;
            WatermarkWindowsService.VaultHardenDelegate hardenCount = delegate(string directory) { hardenAttempts++; };
            SetField(typeof(WatermarkWindowsService), "VaultHardenOverride", hardenCount);
            Directory.CreateDirectory(Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19"));
            string fileTwo = Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19\\NG_two.ngs");
            File.WriteAllText(fileTwo, "evidence-two");
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 0 && hardenAttempts == 1,
                "a degraded owner/DACL read-back neither refused collection nor re-attempted the hardening");
            Expect(File.ReadAllText(fileTwo) == "evidence-two",
                "the degraded-owner round lost the staged source");
            Expect(!(bool)Field(typeof(WatermarkWindowsService), "_vaultAclOk"),
                "the vault latch survived an owner/DACL degradation");

            // Round 3: secure again (latch true), collect the third file into the real
            // vault - the round-2 source (refused earlier) collects as well. No further
            // harden attempt may run while the read-back is healthy.
            SetField(typeof(WatermarkWindowsService), "VaultAclReadbackOverride", aclOk);
            Directory.CreateDirectory(Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19"));
            string fileThree = Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19\\NG_three.ngs");
            File.WriteAllText(fileThree, "evidence-three");
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 2 && hardenAttempts == 1,
                "the re-secured round did not collect both staged files");
            Expect(File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_two.ngs")) == "evidence-two"
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_three.ngs")) == "evidence-three",
                "the re-secured round changed the collected evidence bytes");
            Expect((bool)Field(typeof(WatermarkWindowsService), "_vaultAclOk"),
                "the re-secured round did not set the latch");

            // Round 4: the vault is REPLACED by a junction while the latch is true - the
            // next round must refuse collection AND pruning (no file may land in, be
            // deleted from or be uploaded from the replaced location).
            Directory.Delete(vault, true);
            vaultJunction = vault;
            CreateJunction(vaultJunction, attackerHome);
            Directory.CreateDirectory(Path.Combine(
                staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19"));
            string fileFour = Path.Combine(staging, "NetGuard\\Evidence\\Staging\\2026\\11\\19\\NG_four.ngs");
            File.WriteAllText(fileFour, "evidence-four");
            Expect(WatermarkWindowsService.MoveStagedShots(vault) == 0,
                "evidence was collected into a junction-replaced vault while the latch was still set");
            Expect(File.ReadAllText(fileFour) == "evidence-four",
                "the junction-replaced round lost the staged source");
            Expect(!(bool)Field(typeof(WatermarkWindowsService), "_vaultAclOk"),
                "the latch survived a junction replacement of the vault");

            // Pruning refuses too: stale junk planted at the junction target survives.
            string junkDay = Path.Combine(attackerHome, "Vault\\2020\\01\\01");
            Directory.CreateDirectory(junkDay);
            string junk = Path.Combine(junkDay, "NG_junk.ngs");
            File.WriteAllText(junk, "attacker-junk");
            File.SetLastWriteTime(junk, new DateTime(2020, 1, 1));
            WatermarkWindowsService.VaultDirDelegate vaultDir = delegate { return vault; };
            SetField(typeof(WatermarkWindowsService), "VaultDirPathOverride", vaultDir);
            Invoke(typeof(WatermarkWindowsService), "PruneVault");
            Expect(File.Exists(junk) && File.ReadAllText(junk) == "attacker-junk",
                "PruneVault deleted or touched files at the junction-replaced vault target");
            Expect(File.ReadAllText(Path.Combine(attackerHome, "attacker-marker.txt")) == "attacker",
                "the attacker junction target was disturbed by the refused rounds");
        }
        finally
        {
            ResetStorageServiceSeams();
            if (vaultJunction != null) { try { Directory.Delete(vaultJunction); } catch { } }
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_VaultSecurityIsRecheckedEveryRound");
    }

    /// <summary>
    /// Final review Minor: a permanently conflicting/locked legacy root is not
    /// rescanned on every 2s maintenance tick - the retry backs off at least 60s
    /// (no scan, no delete attempts, no log line) while full success still latches
    /// immediately.
    /// </summary>
    private static void Storage_LegacyMigrationBacksOffAfterFailure()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-storage-backoff-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        try
        {
            ResetStorageServiceSeams();
            string vault = Path.Combine(root, "Vault");
            string legacyScreens = Path.Combine(root, "LegacyInstall\\data\\screens");
            Directory.CreateDirectory(Path.Combine(legacyScreens, "2026\\11\\19"));
            File.WriteAllText(Path.Combine(legacyScreens, "2026\\11\\19\\NG_lock.ngs"), "locked-evidence");
            WatermarkWindowsService.EnsureVaultSecuredOverride = delegate(string path) { return true; };
            int cleared = 0;
            WatermarkWindowsService.ClearMigrationSourcePathOverride = delegate { cleared++; };

            DateTime fakeNow = new DateTime(2026, 11, 19, 12, 0, 0);
            WatermarkWindowsService.NowDelegate clock = delegate { return fakeNow; };
            SetField(typeof(WatermarkWindowsService), "LegacyMigrationNowOverride", clock);
            int logBefore = CountServiceLogLine("[Migrate] legacy migration incomplete");
            int deleteAttempts = 0;
            WatermarkWindowsService.DeleteSourceFileOverride = delegate(string source)
            {
                deleteAttempts++;
                throw new IOException("simulated locked source");
            };

            // Round 1 (locked source): fails, one delete attempt, backoff armed >= 60s.
            object round1 = Invoke(typeof(WatermarkWindowsService), "TryCompleteLegacyMigrationWithBackoff",
                vault, Path.Combine(root, "LegacyExe\\screens"), Path.Combine(root, "LegacyInstall"),
                Path.Combine(root, "PrevInstall"), vault);
            Expect(!(bool)round1 && deleteAttempts == 1,
                "the locked legacy round did not fail after exactly one delete attempt");
            object nextAt = Field(typeof(WatermarkWindowsService), "_nextLegacyMigrationAttempt");
            Expect(((DateTime)nextAt - fakeNow).TotalSeconds >= 60,
                "the legacy migration retry backoff is below 60 seconds");
            Expect(CountServiceLogLine("[Migrate] legacy migration incomplete") == logBefore + 1,
                "the failed legacy round did not log its backoff exactly once");

            // Round 2 (same clock time): skipped entirely - no rescan, no delete attempt,
            // no log line.
            object round2 = Invoke(typeof(WatermarkWindowsService), "TryCompleteLegacyMigrationWithBackoff",
                vault, Path.Combine(root, "LegacyExe\\screens"), Path.Combine(root, "LegacyInstall"),
                Path.Combine(root, "PrevInstall"), vault);
            Expect(!(bool)round2 && deleteAttempts == 1,
                "the legacy migration rescanned before the >= 60s backoff elapsed");
            Expect(CountServiceLogLine("[Migrate] legacy migration incomplete") == logBefore + 1,
                "the backoff window logged the migration failure again");

            // Round 3 (clock advanced, lock released): completes via the REAL armed
            // delete-on-close path (no override); success latches immediately and
            // clears the marker exactly once.
            WatermarkWindowsService.DeleteSourceFileOverride = null;
            fakeNow = fakeNow.AddSeconds(91);
            object round3 = Invoke(typeof(WatermarkWindowsService), "TryCompleteLegacyMigrationWithBackoff",
                vault, Path.Combine(root, "LegacyExe\\screens"), Path.Combine(root, "LegacyInstall"),
                Path.Combine(root, "PrevInstall"), vault);
            Expect((bool)round3 && deleteAttempts == 1 && cleared == 1,
                "the post-backoff retry did not complete the migration and clear the marker once");
            Expect(!File.Exists(Path.Combine(legacyScreens, "2026\\11\\19\\NG_lock.ngs"))
                && File.ReadAllText(Path.Combine(vault, "2026\\11\\19\\NG_lock.ngs")) == "locked-evidence",
                "the post-backoff retry did not verified-move the locked evidence into the vault");

            // Round 4: the success latch is immediate - a further call is a no-op.
            fakeNow = fakeNow.AddSeconds(91);
            object round4 = Invoke(typeof(WatermarkWindowsService), "TryCompleteLegacyMigrationWithBackoff",
                vault, Path.Combine(root, "LegacyExe\\screens"), Path.Combine(root, "LegacyInstall"),
                Path.Combine(root, "PrevInstall"), vault);
            Expect((bool)round4 && deleteAttempts == 1 && cleared == 1,
                "the completed migration did not stay latched as an idempotent no-op");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS Storage_LegacyMigrationBacksOffAfterFailure");
    }

    /// <summary>Counts needle occurrences in the test-bundle service log (throttle checks).</summary>
    private static int CountServiceLogLine(string needle)
    {
        try
        {
            string log = Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data\\logs"),
                "service_log.txt");
            if (!File.Exists(log)) return 0;
            string text = File.ReadAllText(log);
            int count = 0, at = 0;
            while ((at = text.IndexOf(needle, at, StringComparison.Ordinal)) >= 0) { count++; at += needle.Length; }
            return count;
        }
        catch { return 0; }
    }

    /// <summary>
    /// Final review Important: the user-mode legacy merge in ScreenVault merges old
    /// data\screens + data\Vault evidence into the current user staging with the
    /// SHARED verified-copy algorithm - admin mode never migrates, a hash conflict
    /// preserves both files and keeps the HKCU marker, retries back off (no rescan
    /// within 60s), full success clears the marker exactly once and the merge stays
    /// an idempotent no-op afterwards. No real HKCU is touched (seam overrides).
    /// </summary>
    private static void ScreenVault_UserLegacyMergeIsVerifiedAndIdempotent()
    {
        string root = JunctionCapableRoot();
        TempDirs.Add(root);
        try
        {
            ResetStorageServiceSeams();
            string staging = Path.Combine(root, "StagingUser\\NetGuard\\Evidence\\Staging");
            string legacyRoot = Path.Combine(root, "OldUserInstall");
            string legacyScreens = Path.Combine(legacyRoot, "data\\screens");
            string legacyVault = Path.Combine(legacyRoot, "data\\Vault");
            Directory.CreateDirectory(Path.Combine(legacyScreens, "2026\\11\\18"));
            Directory.CreateDirectory(Path.Combine(legacyVault, "2026\\11\\17"));
            Directory.CreateDirectory(Path.Combine(legacyScreens, "2026\\1\\8"));
            string legacyA = Path.Combine(legacyScreens, "2026\\11\\18\\NG_a.ngs");
            string legacyB = Path.Combine(legacyVault, "2026\\11\\17\\NG_b.ngs");
            string junk = Path.Combine(legacyScreens, "2026\\1\\8\\junk.ngs");
            File.WriteAllText(legacyA, "a-evidence");
            File.WriteAllText(legacyB, "b-evidence");
            File.WriteAllText(junk, "junk");
            // A pre-existing conflicting staging copy blocks the full success.
            string stagingA = Path.Combine(staging, "2026\\11\\18\\NG_a.ngs");
            Directory.CreateDirectory(Path.GetDirectoryName(stagingA));
            File.WriteAllText(stagingA, "different-content");

            ScreenVault.StagingDirDelegate stagingDir = delegate { return staging; };
            SetField(typeof(ScreenVault), "StagingDirOverride", stagingDir);
            ScreenVault.UserLegacyRootsDelegate roots = delegate { return new string[] { legacyRoot }; };
            SetField(typeof(ScreenVault), "UserLegacyRootsOverride", roots);
            int markerCleared = 0;
            ScreenVault.UserLegacyMarkerClearedDelegate markerClear = delegate { markerCleared++; };
            SetField(typeof(ScreenVault), "UserLegacyMarkerClearOverride", markerClear);
            DateTime fakeNow = new DateTime(2026, 11, 19, 12, 0, 0);
            ScreenVault.NowDelegate clock = delegate { return fakeNow; };
            SetField(typeof(ScreenVault), "NowOverride", clock);

            // (1) Admin mode never migrates (the SYSTEM service owns it there).
            ScreenVault.UserModeCheckDelegate userModeFalse = delegate { return false; };
            SetField(typeof(ScreenVault), "UserModeInstallOverride", userModeFalse);
            Invoke(typeof(ScreenVault), "RunUserLegacyMigration");
            Expect(File.ReadAllText(legacyA) == "a-evidence" && File.ReadAllText(legacyB) == "b-evidence"
                && markerCleared == 0 && (int)Field(typeof(ScreenVault), "UserLegacyMergeScans") == 0,
                "an admin-mode process ran the user legacy merge");
            Expect((bool)Field(typeof(ScreenVault), "_userLegacyMerged"),
                "the admin-mode skip did not latch the user merge as done");

            // (2) User mode, first round: the conflict blocks full success; the
            // conflict-free file is verified-moved, junk stays, marker kept.
            ScreenVault.UserModeCheckDelegate userModeTrue = delegate { return true; };
            SetField(typeof(ScreenVault), "UserModeInstallOverride", userModeTrue);
            SetField(typeof(ScreenVault), "_userLegacyMerged", false);
            bool round1 = (bool)Invoke(typeof(ScreenVault), "TryMergeUserLegacyEvidence");
            Expect(!round1, "a user legacy round with a hash conflict reported complete success");
            Expect(File.ReadAllText(stagingA) == "different-content"
                && File.ReadAllText(legacyA) == "a-evidence",
                "the conflicting pair was not BOTH preserved (no overwrite, no source loss)");
            Expect(File.ReadAllText(Path.Combine(staging, "2026\\11\\17\\NG_b.ngs")) == "b-evidence"
                && !File.Exists(legacyB),
                "the conflict-free legacy vault file was not verified-moved into staging");
            Expect(File.ReadAllText(junk) == "junk",
                "non-evidence junk was moved or deleted instead of staying in place");
            Expect(markerCleared == 0,
                "the HKCU marker was cleared before the user merge fully succeeded");

            // (3) The loop entry arms a >= 60s backoff; an immediate retry skips the scan.
            Invoke(typeof(ScreenVault), "RunUserLegacyMigration");
            int scansAfterFirst = (int)Field(typeof(ScreenVault), "UserLegacyMergeScans");
            Expect(scansAfterFirst == 1, "the user legacy loop scanned more than once per attempt");
            object nextAt = Field(typeof(ScreenVault), "_nextUserLegacyAttempt");
            Expect(((DateTime)nextAt - fakeNow).TotalSeconds >= 60,
                "the user legacy merge retry backoff is below 60 seconds");
            Invoke(typeof(ScreenVault), "RunUserLegacyMigration");
            Expect((int)Field(typeof(ScreenVault), "UserLegacyMergeScans") == scansAfterFirst,
                "the user legacy merge rescanned before the backoff elapsed");

            // (4) Conflict resolved; after the backoff the retry completes and clears the
            // marker exactly once; the identical duplicate source is cleaned up.
            File.WriteAllText(stagingA, "a-evidence");
            fakeNow = fakeNow.AddSeconds(91);
            Invoke(typeof(ScreenVault), "RunUserLegacyMigration");
            Expect((int)Field(typeof(ScreenVault), "UserLegacyMergeScans") == scansAfterFirst + 1,
                "the post-backoff user legacy retry did not scan exactly once");
            Expect(markerCleared == 1 && !File.Exists(legacyA),
                "the resolved retry did not complete, clear the marker once and clean the duplicate source");
            Expect(File.ReadAllText(Path.Combine(staging, "2026\\11\\18\\NG_a.ngs")) == "a-evidence"
                && File.ReadAllText(Path.Combine(staging, "2026\\11\\17\\NG_b.ngs")) == "b-evidence",
                "the merged staging evidence changed content");
            Expect(Directory.Exists(legacyScreens) && File.Exists(junk),
                "the legacy root was recursively deleted instead of only moving evidence files");

            // (5) The merge latch: a further loop pass is an idempotent no-op.
            fakeNow = fakeNow.AddSeconds(91);
            Invoke(typeof(ScreenVault), "RunUserLegacyMigration");
            Expect((int)Field(typeof(ScreenVault), "UserLegacyMergeScans") == scansAfterFirst + 1
                && markerCleared == 1,
                "the completed user legacy merge did not stay latched as an idempotent no-op");
        }
        finally
        {
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS ScreenVault_UserLegacyMergeIsVerifiedAndIdempotent");
    }

    /// <summary>
    /// Final review Important (targeted re-check): after a change-root USER-mode upgrade the
    /// current staging has not been created yet and the merge may be permanently blocked by
    /// a conflict/lock. The user-mode export fallback must then walk the HKCU
    /// MigrationSourcePath roots so the old data\screens / data\Vault evidence stays
    /// reachable via /exportshots, /exportshotv and export_shots.cmd (all resolve through
    /// ScreenVault.VaultPath). Roots are trailing-backslash trimmed and case-insensitively
    /// deduped; only existing directories qualify; an existing current staging always wins.
    /// No real HKCU is read (seam overrides).
    /// </summary>
    private static void ScreenVault_UserModeExportFallbackReachesMigrationRoots()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-vaultpath-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        string previousEnv = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
        try
        {
            ResetStorageServiceSeams();
            string currentRoot = Path.Combine(root, "CurInstall");
            string oldRoot = Path.Combine(root, "OldInstall");
            string oldScreens = Path.Combine(oldRoot, "data\\screens");
            string oldVault = Path.Combine(oldRoot, "data\\Vault");
            Directory.CreateDirectory(Path.Combine(oldScreens, "2026\\11\\18"));
            File.WriteAllText(Path.Combine(oldScreens, "2026\\11\\18\\NG_old.ngs"), "old-evidence");
            Directory.CreateDirectory(Path.Combine(oldVault, "2026\\11\\17"));
            File.WriteAllText(Path.Combine(oldVault, "2026\\11\\17\\NG_oldv.ngs"), "old-vault-evidence");
            string staging = Path.Combine(root, "NewStaging");

            // Environment isolation instead of UserLegacyRootsOverride: NG_INSTALL_ROOT
            // points at a temporary current root WITHOUT legacy data, and the HKCU
            // MigrationSourcePath read is intercepted at the registry boundary - the
            // public path runs its real HKCU branch, UserLegacyRootsOverride stays null.
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", currentRoot);
            ScreenVault.UserModeCheckDelegate userMode = delegate { return true; };
            SetField(typeof(ScreenVault), "UserModeInstallOverride", userMode);
            ScreenVault.StagingDirDelegate stagingDir = delegate { return staging; };
            SetField(typeof(ScreenVault), "StagingDirOverride", stagingDir);
            ScreenVault.HkcuValueDelegate hkcu = delegate(string name)
            {
                // trailing backslash + case variant of the same root: trimmed and deduped
                return name == "MigrationSourcePath" ? oldRoot + "\\" : "";
            };
            SetField(typeof(ScreenVault), "HkcuNetGuardValueOverride", hkcu);

            // (1) Staging absent + merge blocked: the fallback resolves the OLD root's
            // data\screens - the old evidence stays exportable.
            Expect(string.Equals(ScreenVault.VaultPath(), oldScreens, StringComparison.OrdinalIgnoreCase),
                "user mode did not fall back to the MigrationSourcePath root's data\\screens while staging is absent");
            // (2) The old vault subtree is reached when the old screens root is absent.
            Directory.Delete(oldScreens, true);
            Expect(string.Equals(ScreenVault.VaultPath(), oldVault, StringComparison.OrdinalIgnoreCase),
                "user mode did not fall back to the migration root's data\\Vault when screens is absent");
            // (3) An existing current staging always wins over the migration roots.
            Directory.CreateDirectory(staging);
            Expect(string.Equals(ScreenVault.VaultPath(), staging, StringComparison.OrdinalIgnoreCase),
                "user mode did not prefer the existing current staging over the migration roots");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", previousEnv);
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS ScreenVault_UserModeExportFallbackReachesMigrationRoots");
    }

    /// <summary>Creates the date dirs and writes an encrypted fixture via ScreenVault's own cipher.</summary>
    private static void WriteEncryptedFixture(string rootDir, string relative, byte[] plain)
    {
        string path = Path.Combine(rootDir, relative.Replace('/', '\\'));
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        byte[] blob = (byte[])Invoke(typeof(ScreenVault), "Encrypt", plain);
        File.WriteAllBytes(path, blob);
    }

    private static bool SameBytes(byte[] left, byte[] right)
    {
        if (left == null || right == null || left.Length != right.Length) return false;
        for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
        return true;
    }

    /// <summary>
    /// Final review (multi-root round): a single preferred root is not enough - while the
    /// staging EXISTS and the merge is permanently blocked by a conflict/lock, the old
    /// roots' unique files must stay exportable. /exportshots (default, no explicit
    /// srcDir) aggregates ALL active roots into one merged output (staging first: a same-name
    /// conflict exports the NEW staging copy, never the old one); /exportshotv resolves a
    /// relative path across roots until an actual file is found. The public path runs the
    /// REAL HKCU-reading branch via the HkcuNetGuardValue seam + NG_INSTALL_ROOT
    /// isolation (UserLegacyRootsOverride stays NULL); the current install root precedes
    /// the migration root. Admin/explicit-dir semantics stay single-root.
    /// </summary>
    private static void ScreenVault_UserModeExportAggregatesBlockedMergeRoots()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-multiroot-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        string previousEnv = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
        try
        {
            ResetStorageServiceSeams();
            string staging = Path.Combine(root, "Staging");
            string currentRoot = Path.Combine(root, "CurrentInstall");
            string oldRoot = Path.Combine(root, "OldInstall");
            string currentScreens = Path.Combine(currentRoot, "data\\screens");
            string oldScreens = Path.Combine(oldRoot, "data\\screens");
            string oldVault = Path.Combine(oldRoot, "data\\Vault");

            // New evidence in staging; the same-name conflict file exists in BOTH staging
            // and the old root with DIFFERENT content (the merge is permanently blocked);
            // unique old files stay in the old roots.
            byte[] newPng = new byte[] { 1, 2, 3, 4 };
            byte[] newConflictPng = new byte[] { 5, 5, 5 };
            byte[] oldConflictPng = new byte[] { 9, 9, 9, 9 };
            byte[] curPng = new byte[] { 7, 7 };
            byte[] oldPng = new byte[] { 8, 8, 8, 8, 8 };
            byte[] oldVaultPng = new byte[] { 6, 6 };
            WriteEncryptedFixture(staging, "2026\\11\\20\\NG_new.ngs", newPng);
            WriteEncryptedFixture(staging, "2026\\11\\21\\NG_conflict.ngs", newConflictPng);
            WriteEncryptedFixture(currentScreens, "2026\\11\\19\\NG_cur.ngs", curPng);
            WriteEncryptedFixture(oldScreens, "2026\\11\\18\\NG_old.ngs", oldPng);
            WriteEncryptedFixture(oldScreens, "2026\\11\\21\\NG_conflict.ngs", oldConflictPng);
            WriteEncryptedFixture(oldVault, "2026\\11\\17\\NG_oldv.ngs", oldVaultPng);

            // Environment isolation: NG_INSTALL_ROOT points at the temporary current root
            // and the HKCU MigrationSourcePath read is intercepted at the registry boundary.
            // UserLegacyRootsOverride stays NULL so the real HKCU branch of the public path runs.
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", currentRoot);
            ScreenVault.UserModeCheckDelegate userMode = delegate { return true; };
            SetField(typeof(ScreenVault), "UserModeInstallOverride", userMode);
            ScreenVault.StagingDirDelegate stagingDir = delegate { return staging; };
            SetField(typeof(ScreenVault), "StagingDirOverride", stagingDir);
            ScreenVault.HkcuValueDelegate hkcu = delegate(string name)
            {
                return name == "MigrationSourcePath" ? oldRoot : "";
            };
            SetField(typeof(ScreenVault), "HkcuNetGuardValueOverride", hkcu);

            // (1) All active roots, in order: staging -> current root data\screens ->
            // migration root data\screens -> migration root data\Vault.
            string[] paths = (string[])Invoke(typeof(ScreenVault), "VaultPaths");
            Expect(paths.Length == 4
                && string.Equals(paths[0], staging, StringComparison.OrdinalIgnoreCase)
                && string.Equals(paths[1], currentScreens, StringComparison.OrdinalIgnoreCase)
                && string.Equals(paths[2], oldScreens, StringComparison.OrdinalIgnoreCase)
                && string.Equals(paths[3], oldVault, StringComparison.OrdinalIgnoreCase),
                "the user-mode active root order is not staging -> current root -> migration root (screens before Vault)");

            // (2) /exportshotv resolves per root until a real file is found: new evidence,
            // current-root evidence and both old-root subtrees all resolve.
            Expect(string.Equals((string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\20\\NG_new.ngs"),
                Path.Combine(staging, "2026\\11\\20\\NG_new.ngs"), StringComparison.OrdinalIgnoreCase),
                "the staging was not resolved first for new evidence");
            Expect(string.Equals((string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\19\\NG_cur.ngs"),
                Path.Combine(currentScreens, "2026\\11\\19\\NG_cur.ngs"), StringComparison.OrdinalIgnoreCase),
                "the current install root's data\\screens was not resolved");
            Expect(string.Equals((string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\18\\NG_old.ngs"),
                Path.Combine(oldScreens, "2026\\11\\18\\NG_old.ngs"), StringComparison.OrdinalIgnoreCase),
                "the migration root's data\\screens was not resolved while staging exists");
            Expect(string.Equals((string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\17\\NG_oldv.ngs"),
                Path.Combine(oldVault, "2026\\11\\17\\NG_oldv.ngs"), StringComparison.OrdinalIgnoreCase),
                "the migration root's data\\Vault was not resolved while staging exists");

            // (3) Staging priority: the same-name conflict resolves to the NEW staging
            // copy, never to the old root's (no sacrificing fresh evidence).
            Expect(string.Equals((string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\21\\NG_conflict.ngs"),
                Path.Combine(staging, "2026\\11\\21\\NG_conflict.ngs"), StringComparison.OrdinalIgnoreCase),
                "the same-name conflict resolved to the old root instead of the staging copy");

            // (4) /exportshotv cross-root single export works end to end on a resolved old file.
            string resolvedOld = (string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\18\\NG_old.ngs");
            string singleOut = Path.Combine(root, "single\\NG_old.png");
            Directory.CreateDirectory(Path.GetDirectoryName(singleOut));
            Expect(ScreenVault.ExportShot(resolvedOld, singleOut) == 0
                && SameBytes(File.ReadAllBytes(singleOut), oldPng),
                "the cross-root single export did not decrypt the old-root evidence");

            // (5) /exportshots (default, no explicit srcDir) aggregates every root into ONE
            // merged output; the conflict exports the staging copy, old unique files export too.
            string out1 = Path.Combine(root, "out1");
            Expect((int)Invoke(typeof(ScreenVault), "ExportShotsAllRoots", out1) == 0,
                "the aggregated multi-root export failed");
            Expect(SameBytes(File.ReadAllBytes(Path.Combine(out1, "2026\\11\\20\\NG_new.png")), newPng)
                && SameBytes(File.ReadAllBytes(Path.Combine(out1, "2026\\11\\19\\NG_cur.png")), curPng)
                && SameBytes(File.ReadAllBytes(Path.Combine(out1, "2026\\11\\18\\NG_old.png")), oldPng)
                && SameBytes(File.ReadAllBytes(Path.Combine(out1, "2026\\11\\17\\NG_oldv.png")), oldVaultPng),
                "the aggregated export lost a root's unique evidence");
            Expect(SameBytes(File.ReadAllBytes(Path.Combine(out1, "2026\\11\\21\\NG_conflict.png")), newConflictPng),
                "the aggregated export wrote the old root's conflict copy instead of the staging copy");

            // (6) Admin semantics stay single-root: plain path combine against the machine vault.
            ScreenVault.UserModeCheckDelegate adminMode = delegate { return false; };
            SetField(typeof(ScreenVault), "UserModeInstallOverride", adminMode);
            Expect(string.Equals((string)Invoke(typeof(ScreenVault), "ResolveEvidencePath", "2026\\11\\18\\NG_old.ngs"),
                Path.Combine(NgStorage.VaultDir(), "2026\\11\\18\\NG_old.ngs"), StringComparison.OrdinalIgnoreCase),
                "admin mode lost the single-root path-combine semantics");
            string[] adminPaths = (string[])Invoke(typeof(ScreenVault), "VaultPaths");
            Expect(adminPaths.Length == 1
                && string.Equals(adminPaths[0], NgStorage.VaultDir(), StringComparison.OrdinalIgnoreCase),
                "admin mode did not stay a single machine-vault root");

            // (7) Guard dispatch wiring (source assertions): the default /exportshots
            // aggregates all roots, an explicit srcDir keeps ExportShots, /exportshotv
            // resolves per root and /vaultpaths lists every active root.
            string guard = File.ReadAllText(RepoFile("WatermarkGuard.cs"));
            Expect(guard.IndexOf("src == null ? ScreenVault.ExportShotsAllRoots(dst) : ScreenVault.ExportShots(src, dst)",
                StringComparison.Ordinal) >= 0,
                "Guard default /exportshots does not aggregate all roots (explicit srcDir must keep ExportShots)");
            Expect(guard.IndexOf("ScreenVault.ResolveEvidencePath(args[xi + 1])", StringComparison.Ordinal) >= 0,
                "/exportshotv does not resolve the relative path across roots");
            int vaultpathsAt = guard.IndexOf("\"/vaultpaths\"", StringComparison.Ordinal);
            Expect(vaultpathsAt >= 0 && guard.IndexOf("ScreenVault.VaultPaths()", vaultpathsAt, StringComparison.Ordinal) >= 0,
                "Guard does not expose the multi-root list via /vaultpaths");

            // (8) export_shots.cmd wiring: user mode without an explicit source dir uses the
            // Guard default aggregate export and searches single shots across every root.
            string cmd = ReadScript(RepoFile("templates\\export_shots.cmd"));
            Expect(cmd.IndexOf("if \"!MULTIROOT!\"==\"1\"", StringComparison.Ordinal) >= 0
                && cmd.IndexOf("\"!TOOL!\" /exportshots \"\" \"!OUT!\"", StringComparison.Ordinal) >= 0,
                "export_shots.cmd user mode does not use the Guard default aggregate export");
            Expect(cmd.IndexOf("\"!TOOL!\" /vaultpaths", StringComparison.Ordinal) >= 0,
                "export_shots.cmd single-shot search does not enumerate all roots");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", previousEnv);
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS ScreenVault_UserModeExportAggregatesBlockedMergeRoots");
    }

    /// <summary>
    /// Final review (compat patch): the aggregated default export never silently succeeds
    /// (no evidence -> exit 1, no resolvable root -> exit 1, the admin guidance stays),
    /// the explicit srcDir keeps the original ExportShots semantics, the public path
    /// dedupes case-variant duplicate roots, and export_shots.cmd runs every for /f tool
    /// call in the usebackq BACKQUOTE form with the path kept in double quotes, so for /f
    /// calls survive tool paths with parentheses/specials while the multi-root prompt
    /// stops promising the per-root raw count.
    /// </summary>
    private static void ScreenVault_MultiRootExportCountingAndExitCodesStayHonest()
    {
        string root = Path.Combine(Path.GetTempPath(), "ng-multir-count-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        TempDirs.Add(root);
        string previousEnv = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
        try
        {
            ResetStorageServiceSeams();
            string emptyStaging = Path.Combine(root, "EmptyStaging");
            Directory.CreateDirectory(emptyStaging);
            string bareRoot = Path.Combine(root, "BareRoot");
            Directory.CreateDirectory(bareRoot);
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", bareRoot);
            ScreenVault.UserModeCheckDelegate userMode = delegate { return true; };
            SetField(typeof(ScreenVault), "UserModeInstallOverride", userMode);
            ScreenVault.StagingDirDelegate stagingDir = delegate { return emptyStaging; };
            SetField(typeof(ScreenVault), "StagingDirOverride", stagingDir);
            ScreenVault.HkcuValueDelegate noRoots = delegate(string name) { return ""; };
            SetField(typeof(ScreenVault), "HkcuNetGuardValueOverride", noRoots);

            // (1) Roots exist but contain no .ngs anywhere: exit code 1 (never silent success).
            Expect((int)Invoke(typeof(ScreenVault), "ExportShotsAllRoots", Path.Combine(root, "out1")) == 1,
                "an empty multi-root export returned silent success instead of exit code 1");

            // (2) No resolvable root at all (staging missing, no legacy roots): exit 1.
            string missingStaging = Path.Combine(root, "DoesNotExist");
            ScreenVault.StagingDirDelegate absentStaging = delegate { return missingStaging; };
            SetField(typeof(ScreenVault), "StagingDirOverride", absentStaging);
            SetField(typeof(ScreenVault), "_root", "");
            Expect((int)Invoke(typeof(ScreenVault), "ExportShotsAllRoots", Path.Combine(root, "out2")) == 1,
                "a multi-root export with no resolvable root returned silent success instead of exit code 1");

            // The failure path keeps the admin guidance and has no silent return 0 left.
            string vaultSource = File.ReadAllText(RepoFile("ScreenVault.cs"));
            string allRootsSection = ScriptSection(vaultSource, "public static int ExportShotsAllRoots",
                "磁盘配额");
            Expect(allRootsSection.IndexOf("管理员身份", StringComparison.Ordinal) >= 0,
                "the multi-root failure path lost the run-as-administrator guidance");
            Expect(allRootsSection.IndexOf("return 0;", StringComparison.Ordinal) < 0,
                "ExportShotsAllRoots still carries a silent return 0");

            // (3) Explicit srcDir keeps the original ExportShots semantics.
            string explicitEmpty = Path.Combine(root, "ExplicitEmpty");
            Directory.CreateDirectory(explicitEmpty);
            Expect(ScreenVault.ExportShots(explicitEmpty, Path.Combine(root, "out3")) == 0,
                "an explicit-srcDir export of an existing empty directory changed semantics (no files = 0)");
            Expect(ScreenVault.ExportShots(Path.Combine(root, "MissingDir"), Path.Combine(root, "out4")) == 1,
                "an explicit-srcDir export of a missing directory changed semantics (src not found = 1)");

            // (4) Case-variant duplicate roots dedupe on the public path (not only trailing
            // slashes): InstallRoot is the CASE VARIANT of the HKCU MigrationSourcePath root.
            SetField(typeof(ScreenVault), "StagingDirOverride", stagingDir);
            SetField(typeof(ScreenVault), "_root", "");
            string oldRoot = Path.Combine(root, "OldInstall");
            string oldScreens = Path.Combine(oldRoot, "data\\screens");
            Directory.CreateDirectory(Path.Combine(oldScreens, "2026\\11\\18"));
            ScreenVault.HkcuValueDelegate hkcuOld = delegate(string name)
            {
                return name == "MigrationSourcePath" ? oldRoot : "";
            };
            SetField(typeof(ScreenVault), "HkcuNetGuardValueOverride", hkcuOld);
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", oldRoot.ToUpper());
            string[] paths = (string[])Invoke(typeof(ScreenVault), "VaultPaths");
            Expect(paths.Length == 2
                && string.Equals(paths[0], emptyStaging, StringComparison.OrdinalIgnoreCase)
                && string.Equals(paths[1], oldScreens, StringComparison.OrdinalIgnoreCase),
                "a case-variant duplicate root was not deduped case-insensitively on the public path");

            // (5) REAL paren-named tool directory: the usebackq + quoted backquote form
            // keeps the for /f call intact (the %%~sI short path is NOT a fix - the 8.3
            // name of "Tools (x86 dir)" is "TOOLS(~1", which still carries a paren).
            string parenDir = Path.Combine(root, "Tools (x86 dir)");
            Directory.CreateDirectory(parenDir);
            File.WriteAllText(Path.Combine(parenDir, "echoargs.cmd"), "@echo PAREN-OK\r\n");
            string smoke = Path.Combine(root, "parensmoke.cmd");
            File.WriteAllText(smoke,
                "@echo off\r\n"
                + "setlocal enabledelayedexpansion\r\n"
                + "set \"TOOL=" + parenDir + "\\echoargs.cmd\"\r\n"
                + "set \"RESULT=\"\r\n"
                + "for /f \"usebackq delims=\" %%P in (`\"!TOOL!\" /vaultpath 2^>nul`) do set \"RESULT=%%P\"\r\n"
                + "echo RESULT=!RESULT!\r\n");
            string smokeOut = RunCaptureCommand(smoke);
            Expect(smokeOut.IndexOf("RESULT=PAREN-OK", StringComparison.Ordinal) >= 0,
                "the usebackq backquote pattern failed for a tool path with parentheses: " + smokeOut);

            // (6) export_shots.cmd wiring: usebackq backquote tool calls + no raw-count promise.
            // The template is GBK: read it as cp936 so the localized prompts stay readable.
            string cmdText = File.ReadAllText(RepoFile("templates\\export_shots.cmd"), Encoding.GetEncoding(936));
            Expect(cmdText.IndexOf("usebackq", StringComparison.Ordinal) >= 0,
                "the for /f tool calls do not use the usebackq backquote form");
            Expect(cmdText.IndexOf("for /f \"usebackq delims=\" %%P in (`\"!TOOL!\" /vaultpath`)",
                StringComparison.Ordinal) >= 0,
                "the /vaultpath call does not use the safe backquote form");
            Expect(cmdText.IndexOf("'\"!TOOL!\" /vaultpath'", StringComparison.Ordinal) < 0,
                "the /vaultpath for /f call still uses the fragile single-quote form");
            Expect(cmdText.IndexOf("usebackq delims=\" %%R in (`\"!TOOL!\" /vaultpaths 2^>nul`)",
                StringComparison.Ordinal) >= 0,
                "the /vaultpaths root enumeration does not use the safe backquote form");
            Expect(cmdText.IndexOf("导出数以 Guard 输出为准", StringComparison.Ordinal) >= 0,
                "the multi-root prompt still promises the per-root raw count");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", previousEnv);
            ResetStorageServiceSeams();
            try { Directory.Delete(root, true); } catch { }
            TempDirs.Remove(root);
        }
        Console.WriteLine("PASS ScreenVault_MultiRootExportCountingAndExitCodesStayHonest");
    }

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
    /// Task 4: the previous user's adaptive_scope=global / adaptive_perf=fast residue is
    /// reset by the fixed SafeBaseline on EVERY non-consume path (identity-pending,
    /// non-active session, identity mismatch) - the old incremental line parser keeps
    /// no previous-user adaptive value - and a matching active session consumes the
    /// ready adaptive values normally.
    /// </summary>
    private static void Overlay_AdaptiveScopePerfResetBySafeBaseline()
    {
        WatermarkForm form = NewOverlayForm();
        try
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            MemoryStore store = new MemoryStore();
            WriteReadyWire(store, Ident("alice", 1, 100, 5), "pol-alice", 7,
                "adaptive_scope=global\nadaptive_perf=fast\nscreenshot_policy=audit\npolicy_rev=7\n");
            form.WatchCacheStoreOverride = store;
            form.BundleMode = WatchV1BundleMode.Watch;
            Expect(form.RunWatchCacheTick(), "the ready wire was not applied");
            Expect((string)Field(form, "_adaptiveScope") == "global",
                "the active-session tick did not apply the cached adaptive scope");
            Expect((string)Field(form, "_adaptivePerf") == "fast",
                "the active-session tick did not apply the cached adaptive perf");
            MonitorBucketCache cache = (MonitorBucketCache)Field(form, "_monitorBucketCache");
            Expect(cache.Scope == AdaptiveScope.Global, "the cached adaptive scope did not reach the bucket cache");
            Expect(cache.GridConfirmation == GridConfirmationMode.Fast,
                "the cached adaptive perf did not reach the grid confirmation");

            // (a) identity switch: the pending wire carries the EXACT SafeBaseline - the
            // previous user's global/fast adaptive values cannot survive it.
            WritePendingWire(store, Ident("bob", 2, 200, 6));
            Expect(form.RunWatchCacheTick(), "the pending wire was not applied");
            Expect((string)Field(form, "_adaptiveScope") == "local",
                "identity-pending kept the previous user's adaptive scope");
            Expect((string)Field(form, "_adaptivePerf") == "smart",
                "identity-pending kept the previous user's adaptive perf");
            Expect(cache.Scope == AdaptiveScope.Local, "identity-pending did not reset the bucket cache scope");
            Expect(cache.GridConfirmation == GridConfirmationMode.Smart,
                "identity-pending did not reset the grid confirmation");

            // (b) bob's ready wire carries global/fast again; a NON-ACTIVE session must
            // consume the SafeBaseline instead of bob's adaptive values.
            WriteReadyWire(store, Ident("bob", 2, 200, 6), "pol-bob", 9,
                "adaptive_scope=global\nadaptive_perf=fast\nscreenshot_policy=watermark\npolicy_rev=9\n");
            SetField(typeof(WatermarkForm), "_uiSessionLocked", true);
            Expect(form.RunWatchCacheTick(), "the non-active-session tick did not run");
            Expect((string)Field(form, "_adaptiveScope") == "local",
                "a non-active session consumed the active user's adaptive scope");
            Expect((string)Field(form, "_adaptivePerf") == "smart",
                "a non-active session consumed the active user's adaptive perf");
            Expect(cache.Scope == AdaptiveScope.Local && cache.GridConfirmation == GridConfirmationMode.Smart,
                "a non-active session consumed the active user's adaptive bucket state");

            // (c) interactive again: bob's ready adaptive values apply normally.
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            Expect(form.RunWatchCacheTick(), "the interactivity flip back did not re-consume the ready wire");
            Expect((string)Field(form, "_adaptiveScope") == "global" &&
                   (string)Field(form, "_adaptivePerf") == "fast",
                "the re-interactive session did not restore the ready adaptive values");
            Expect(cache.Scope == AdaptiveScope.Global && cache.GridConfirmation == GridConfirmationMode.Fast,
                "the re-interactive session did not restore the adaptive bucket state");

            // (d) an identity-MISMATCHED ready wire applies the SafeBaseline adaptive values.
            WriteReadyWire(store, Ident("eve", 3, 300, 7), "pol-eve", 11,
                "adaptive_scope=global\nadaptive_perf=fast\npolicy_rev=11\n");
            using (LocalIdentityScope mismatch = new LocalIdentityScope("mallory", 9))
            {
                Expect(form.RunWatchCacheTick(), "the identity-mismatch tick did not run");
                Expect((string)Field(form, "_adaptiveScope") == "local",
                    "an identity-MISMATCHED ready wire kept the overlay adaptive scope");
                Expect((string)Field(form, "_adaptivePerf") == "smart",
                    "an identity-MISMATCHED ready wire kept the overlay adaptive perf");
            }

            // (e) a revoked wire applies the same fixed SafeBaseline adaptive values.
            Expect(NewWriter(store).WriteRevoked(Ident("eve", 3, 300, 7), "10.1.1.1")
                == WatchV1CacheWriteResult.Written, "the fixture revoked wire was rejected");
            Expect(form.RunWatchCacheTick(), "the revoked tick did not run");
            Expect((string)Field(form, "_adaptiveScope") == "local",
                "a revoked wire kept the previous user's adaptive scope");
            Expect((string)Field(form, "_adaptivePerf") == "smart",
                "a revoked wire kept the previous user's adaptive perf");
            Expect(cache.Scope == AdaptiveScope.Local && cache.GridConfirmation == GridConfirmationMode.Smart,
                "a revoked wire kept the previous user's adaptive bucket state");
        }
        finally
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            form.Dispose();
        }
        Console.WriteLine("PASS Overlay_AdaptiveScopePerfResetBySafeBaseline");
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
    /// Task 3: reflection invocation selecting the overload whose parameter types
    /// match the supplied arguments (the parameterless overload above is kept).
    /// </summary>
    private static object Invoke(object target, string name, params object[] args)
    {
        Type type = target as Type;
        object instance = type == null ? target : null;
        if (type == null) type = target.GetType();
        MethodInfo[] methods = type.GetMethods(
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        int count = args == null ? 0 : args.Length;
        for (int i = 0; i < methods.Length; i++)
        {
            if (!string.Equals(methods[i].Name, name, StringComparison.Ordinal)) continue;
            ParameterInfo[] parameters = methods[i].GetParameters();
            if (parameters.Length != count) continue;
            bool match = true;
            for (int p = 0; p < parameters.Length; p++)
            {
                if (args[p] == null)
                {
                    if (parameters[p].ParameterType.IsValueType) { match = false; break; }
                    continue;
                }
                if (!parameters[p].ParameterType.IsInstanceOfType(args[p])) { match = false; break; }
            }
            if (!match) continue;
            return methods[i].Invoke(instance, args);
        }
        throw new MissingMethodException(type.FullName + "." + name);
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
        return SelectTests(entries, suite, null, selected);
    }

    private static int SelectTests(IList<TestEntry> entries, string suite, string filter, List<TestEntry> selected)
    {
        bool all = suite == null || string.Equals(suite, "All", StringComparison.OrdinalIgnoreCase);
        for (int i = 0; i < entries.Count; i++)
        {
            if ((all || string.Equals(entries[i].Suite, suite, StringComparison.OrdinalIgnoreCase))
                && (filter == null || entries[i].Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0))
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
        string filter;
        return ParseArguments(args, out root, out suite, out filter);
    }

    private static int ParseArguments(string[] args, out string root, out string suite, out string filter)
    {
        root = null;
        suite = "All";
        filter = null;
        bool suiteSeen = false;
        bool filterSeen = false;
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
                    Console.WriteLine("Usage: WatchV1GuardTests.exe [temp-root] [--suite <name>] [--filter <substring>]");
                    return 2;
                }
                suiteSeen = true;
                suite = args[++i];
            }
            else if (args[i] == "--filter")
            {
                if (filterSeen || i + 1 >= args.Length)
                {
                    Console.WriteLine("Usage: WatchV1GuardTests.exe [temp-root] [--suite <name>] [--filter <substring>]");
                    return 2;
                }
                filterSeen = true;
                filter = args[++i];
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

    // --- Task 14: the identity wire, the protocol-2 bundle gate and the downgrade flow ---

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

    /// <summary>Sets the consumer-side local identity override and restores the previous pair on Dispose.</summary>
    private sealed class LocalIdentityScope : IDisposable
    {
        private readonly Func<string> _previousUsername;
        private readonly Func<long> _previousSessionId;

        internal LocalIdentityScope(string username, long sessionId)
        {
            _previousUsername = WatchV1ConsumerIdentity.UsernameOverride;
            _previousSessionId = WatchV1ConsumerIdentity.SessionIdOverride;
            WatchV1ConsumerIdentity.UsernameOverride = delegate { return username; };
            WatchV1ConsumerIdentity.SessionIdOverride = delegate { return sessionId; };
        }

        public void Dispose()
        {
            WatchV1ConsumerIdentity.UsernameOverride = _previousUsername;
            WatchV1ConsumerIdentity.SessionIdOverride = _previousSessionId;
        }
    }

    /// <summary>
    /// The Task 14 identity wire: the consumer compares the signed plaintext
    /// watch_username/watch_session_id against the LOCAL normalized Environment.UserName +
    /// session id. A missing field or a mismatch applies the SAME fixed SafeBaseline - the
    /// Service being down can never let session B consume user A's ready KV - and a matching
    /// local identity consumes the ready wire normally.
    /// </summary>
    private static void Bundle_IdentityMismatchUsesSafeBaseline()
    {
        // (a) GUARD: user A's ready wire vs a session-B consumer -> the fixed SafeBaseline.
        ResetGuardWatchConsumer();
        MemoryStore guardStore = new MemoryStore();
        WriteReadyWire(guardStore, Ident("user-a", 3, 100, 5), "pol-a", 7,
            "screenshot_policy=audit\nopacity=90\nemp_id=alice\npolicy_id=pol-a\npolicy_rev=7\npolicy_hash=fnv-a\n");
        GuardProgram.WatchCacheStoreOverride = guardStore;
        GuardProgram.ResolveWatchBundleMode();
        Expect(GuardProgram.WatchBundleMode == WatchV1BundleMode.Watch, "the fixture did not resolve Guard Watch mode");
        using (LocalIdentityScope mismatch = new LocalIdentityScope("user-b", 3))
        {
            SetField(typeof(GuardProgram), "_screenshotPolicy", "allow");
            Expect(GuardProgram.RunWatchPolicyTick(), "the mismatched identity tick did not run");
            Expect((string)GuardScreenshotPolicy() == "block",
                "an identity-MISMATCHED ready wire moved the Guard's screenshot policy");
            WritePendingWire(guardStore, Ident("user-a", 3, 100, 5));
            Expect(GuardProgram.RunWatchPolicyTick(), "the pending tick did not run");
            Expect((string)GuardScreenshotPolicy() == "block",
                "the pending SafeBaseline did not keep the Guard on block");
        }
        // The MATCHING local identity consumes the same session's ready wire.
        using (LocalIdentityScope match = new LocalIdentityScope("user-a", 3))
        {
            WriteReadyWire(guardStore, Ident("user-a", 3, 100, 5), "pol-a2", 9,
                "screenshot_policy=watermark\nopacity=77\nemp_id=alice\npolicy_id=pol-a2\npolicy_rev=9\npolicy_hash=fnv-b\n");
            Expect(GuardProgram.RunWatchPolicyTick(), "the matching identity tick did not run");
            Expect((string)GuardScreenshotPolicy() == "watermark",
                "the MATCHING local identity did not consume the ready wire");
        }
        // A SESSION mismatch is a mismatch too (same user, different session). The wire is
        // written first (the fixture write sets the consumer override to the WIRE identity);
        // the mismatch scope then flips ONLY the consumer's session before the tick.
        WriteReadyWire(guardStore, Ident("user-a", 3, 100, 6), "pol-a3", 11,
            "screenshot_policy=allow\nopacity=55\nemp_id=alice\npolicy_id=pol-a3\npolicy_rev=11\npolicy_hash=fnv-c\n");
        using (LocalIdentityScope sessionMismatch = new LocalIdentityScope("user-a", 9))
        {
            Expect(GuardProgram.RunWatchPolicyTick(), "the session-mismatch tick did not run");
            Expect((string)GuardScreenshotPolicy() == "block",
                "a session-MISMATCHED ready wire moved the Guard's screenshot policy");
        }
        GuardProgram.WatchCacheStoreOverride = null;

        // (b) OVERLAY: the same three-way rule on the UI consumer.
        WatermarkForm form = NewOverlayForm();
        try
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            MemoryStore overlayStore = new MemoryStore();
            WriteReadyWire(overlayStore, Ident("user-a", 3, 100, 5), "pol-a", 7,
                "screenshot_policy=audit\nopacity=90\nemp_id=alice\npolicy_id=pol-a\npolicy_rev=7\npolicy_hash=fnv-a\n");
            form.WatchCacheStoreOverride = overlayStore;
            form.BundleMode = WatchV1BundleMode.Watch;
            using (LocalIdentityScope mismatch = new LocalIdentityScope("mallory", 3))
            {
                Expect(form.RunWatchCacheTick(), "the mismatched identity tick did not run");
                Expect((string)Field(form, "_empId") == "",
                    "an identity-MISMATCHED ready wire kept the overlay emp_id");
                Expect((int)Field(form, "_opacity") == 22,
                    "an identity-MISMATCHED ready wire kept the overlay opacity");
                Expect((string)Field(form, "_screenshotPolicy") == "block",
                    "an identity-MISMATCHED ready wire kept the overlay screenshot policy");
            }
            using (LocalIdentityScope match = new LocalIdentityScope("user-a", 3))
            {
                Expect(form.RunWatchCacheTick(), "the matching identity tick did not run");
                Expect((string)Field(form, "_empId") == "alice",
                    "the MATCHING local identity did not consume the overlay ready wire");
                Expect((int)Field(form, "_opacity") == 90,
                    "the MATCHING local identity did not apply the overlay opacity");
            }
            // A SESSION mismatch is a mismatch too: the wire is written first (the fixture write
            // sets the consumer override to the wire identity), the scope flips ONLY the session.
            WriteReadyWire(overlayStore, Ident("user-a", 3, 100, 6), "pol-a9", 12,
                "screenshot_policy=allow\nopacity=55\nemp_id=eve\npolicy_id=pol-a9\npolicy_rev=12\npolicy_hash=fnv-d\n");
            using (LocalIdentityScope sessionMismatch = new LocalIdentityScope("user-a", 9))
            {
                Expect(form.RunWatchCacheTick(), "the session-mismatch tick did not run");
                Expect((string)Field(form, "_empId") == "",
                    "a session-MISMATCHED ready wire kept the overlay emp_id");
                Expect((int)Field(form, "_opacity") == 22,
                    "a session-MISMATCHED ready wire kept the overlay opacity");
            }
        }
        finally
        {
            SetField(typeof(WatermarkForm), "_uiSessionLocked", false);
            form.Dispose();
        }

        // (c) The strict reader REQUIRES the plaintext identity fields: a protocol-1 wire (the
        // Task 13 ten-metadata format without watch_username/watch_session_id) fails closed.
        MemoryStore oldWireStore = new MemoryStore();
        oldWireStore.Save(BuildProtocolOneReadyWire(Ident("user-a", 3, 100, 5),
            "pol-a", 7, "screenshot_policy=audit\nopacity=90\npolicy_id=pol-a\npolicy_rev=7\n"));
        WatchV1CacheReader reader = new WatchV1CacheReader(oldWireStore, LocalPolicyKey());
        Expect(reader.ReadVerified() == null,
            "a protocol-1 wire without the plaintext identity fields still verified");
        Expect(WatchV1BundleGate.ResolveConsumerMode(reader) == WatchV1BundleMode.Legacy,
            "a protocol-1 wire enabled Watch mode on an identity-wire-capable consumer");
        Console.WriteLine("PASS Bundle_IdentityMismatchUsesSafeBaseline");
    }

    /// <summary>
    /// Builds the Task 13 protocol-1 wire (ten metadata lines, no watch_username/watch_session_id)
    /// for the strict-reader rejection fixture.
    /// </summary>
    private static string BuildProtocolOneReadyWire(WatchV1Identity identity, string policyId, long rev, string kv)
    {
        // Derive the protocol-1 bytes from the protocol-2 writer output by stripping the two
        // identity lines and re-signing (the local HMAC key is the same).
        MemoryStore scratch = new MemoryStore();
        WatchV1CacheWriter writer = new WatchV1CacheWriter(scratch, LocalPolicyKey(), null);
        Expect(writer.WriteReady(policyId, rev, HashOf(policyId), kv, identity, "10.1.1.1", "watch")
            == WatchV1CacheWriteResult.Written, "the fixture protocol-2 wire was rejected");
        string wire = scratch.Load();
        int usernameAt = wire.IndexOf("watch_username=", StringComparison.Ordinal);
        Expect(usernameAt > 0, "the fixture wire lacks the username field");
        int sessionEnd = wire.IndexOf('\n', wire.IndexOf("watch_session_id=", StringComparison.Ordinal));
        Expect(sessionEnd > usernameAt, "the fixture wire lacks the session field");
        string stripped = wire.Substring(0, usernameAt) + wire.Substring(sessionEnd + 1);
        string body = stripped.Substring(0, stripped.LastIndexOf("#hmac=", StringComparison.Ordinal));
        byte[] code;
        using (HMACSHA256 hmac = new HMACSHA256(LocalPolicyKey()))
            code = hmac.ComputeHash(Encoding.UTF8.GetBytes(body));
        StringBuilder text = new StringBuilder(code.Length * 2);
        for (int i = 0; i < code.Length; i++) text.Append(code[i].ToString("x2", CultureInfo.InvariantCulture));
        return body + "#hmac=" + text;
    }

    /// <summary>
    /// The Task 13 wire-capability gate: WatchV1ConsumerCapability.BundleProtocol is 2 (the
    /// plaintext identity wire); the Service bundle gate passes ONLY when BOTH markers declare
    /// protocol 2 - old protocol-1 markers keep the whole bundle on Legacy.
    /// </summary>
    private static void Rollout_RequiresIdentityWireCapableConsumersBeforeEnable()
    {
        string auditDir = Path.Combine(Path.GetTempPath(), "ng-guard-rollout-" + Guid.NewGuid().ToString("N"));
        TempDirs.Add(auditDir);
        Directory.CreateDirectory(auditDir);
        try
        {
            Expect(WatchV1ConsumerCapability.BundleProtocol == 2,
                "the identity wire did not raise the bundle consumer protocol to 2");

            // A protocol-1 marker (an old Task 13 consumer) NEVER passes the current gate.
            File.WriteAllText(Path.Combine(auditDir, WatchV1ConsumerCapability.GuardMarkerFileName),
                "policyWatchV1 1 guard\n", new UTF8Encoding(false));
            File.WriteAllText(Path.Combine(auditDir, WatchV1ConsumerCapability.OverlayMarkerFileName),
                "policyWatchV1 1 overlay\n", new UTF8Encoding(false));
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "protocol-1 markers passed the protocol-2 bundle gate");

            // A partial upgrade (a protocol-2 Guard marker over a protocol-1 Overlay marker) fails.
            WatchV1ConsumerCapability.WriteMarker(auditDir, WatchV1ConsumerCapability.GuardComponent);
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "a partial protocol-2/protocol-1 bundle passed the bundle gate");
            WatchV1ConsumerCapability.WriteMarker(auditDir, WatchV1ConsumerCapability.OverlayComponent);
            Expect(WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "both protocol-2 markers did not pass the bundle gate");

            // The markers are EXACT: a wrong capability, protocol or component never passes.
            File.WriteAllText(Path.Combine(auditDir, WatchV1ConsumerCapability.OverlayMarkerFileName),
                "policyWatchV1 2 guard\n", new UTF8Encoding(false));
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "a wrong-component marker passed the bundle gate");
            WatchV1ConsumerCapability.WriteMarker(auditDir, WatchV1ConsumerCapability.OverlayComponent);
            Expect(WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "the restored protocol-2 overlay marker did not pass the bundle gate");

            // The flag still gates everything: no markers matter without the enablement flag.
            Expect(!WatchV1ServiceBundleGate.Evaluate(false, auditDir),
                "the bundle gate passed without the enablement flag");
        }
        finally
        {
            try { Directory.Delete(auditDir, true); } catch { }
            TempDirs.Remove(auditDir);
        }
        Console.WriteLine("PASS Rollout_RequiresIdentityWireCapableConsumersBeforeEnable");
    }

    /// <summary>
    /// The enable flow restarts the WHOLE bundle in the documented order: confirm BOTH
    /// protocol-2 markers, set the enablement flag, then restart Service + Guard + Overlay
    /// together (never a dual-channel window), and a service restart recreates the supervisor
    /// over the CURRENT credential (a reprovision that changed the deviceId never reuses the
    /// old bundle).
    /// </summary>
    private static void Rollout_EnableRestartsWholeBundle()
    {
        string installPath = RepoFile("templates\\install.cmd");
        string install = null;
        try { install = File.ReadAllText(installPath, Encoding.UTF8); }
        catch (DecoderFallbackException) { install = File.ReadAllText(installPath, Encoding.Default); }
        string[] lines = install.Split('\n');
        int markerCheckAt = -1;
        int flagSetAt = -1;
        int restartCallAt = -1;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r');
            if (markerCheckAt < 0 && line.IndexOf("watch_v1_guard.cap", StringComparison.Ordinal) >= 0
                && line.IndexOf("watch_v1_overlay.cap", StringComparison.Ordinal) >= 0)
                markerCheckAt = i;
            if (flagSetAt < 0 && line.IndexOf("WatchV1BundleEnabled", StringComparison.Ordinal) >= 0
                && line.IndexOf("reg add", StringComparison.OrdinalIgnoreCase) >= 0)
                flagSetAt = i;
            if (restartCallAt < 0 && line.IndexOf("call :WATCH_RESTART_BUNDLE", StringComparison.Ordinal) >= 0)
                restartCallAt = i;
        }
        Expect(markerCheckAt >= 0,
            "install.cmd does not confirm BOTH capability markers before enabling the bundle");
        Expect(flagSetAt >= 0,
            "install.cmd does not set the WatchV1BundleEnabled enablement flag");
        Expect(restartCallAt >= 0,
            "install.cmd does not restart the whole bundle (Service + Guard + Overlay) after enabling");
        Expect(markerCheckAt < flagSetAt && flagSetAt < restartCallAt,
            "the enable order changed: markers must be confirmed before the flag, the flag before the whole-group restart ("
            + markerCheckAt + "/" + flagSetAt + "/" + restartCallAt + ")");
        // Task 14 fix round 1 (I2): the provisioning block FAILS CLOSED - the out-of-band secret
        // is validated in memory BEFORE any secret value exists, a regini ACL hardening
        // failure EXITS before any secret write / flag / restart, and the flag is never set
        // while the hardening failed.
        int validateCallAt = -1;
        int reginiExitAt = -1;
        int firstSecretWriteAt = -1;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r');
            if (validateCallAt < 0 && line.IndexOf("call :WATCH_VALIDATE_SECRET", StringComparison.Ordinal) >= 0)
                validateCallAt = i;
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
        Expect(reginiExitAt >= 0,
            "install.cmd does not fail closed when the regini ACL hardening fails");
        Expect(firstSecretWriteAt >= 0, "install.cmd does not write the provisioned secret values");
        Expect(validateCallAt < firstSecretWriteAt, "install.cmd writes the secret before validating it");
        Expect(reginiExitAt < firstSecretWriteAt,
            "install.cmd writes the secret even when the regini hardening failed");
        Expect(reginiExitAt < flagSetAt,
            "install.cmd sets the enablement flag before the regini failure exit");
        // The whole-group restart block covers all three components: sc stop + sc start the
        // Service, kill + relaunch Guard AND Overlay (one bundle, never a dual channel).
        int restartLabel = -1;
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].Trim('\r').StartsWith(":WATCH_RESTART_BUNDLE", StringComparison.Ordinal))
            {
                restartLabel = i;
                break;
            }
        }
        Expect(restartLabel > 0, "install.cmd has no :WATCH_RESTART_BUNDLE block");
        StringBuilder restartBlock = new StringBuilder();
        for (int i = restartLabel; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r');
            restartBlock.Append(line).Append('\n');
            if (line.IndexOf("goto :eof", StringComparison.OrdinalIgnoreCase) >= 0) break;
        }
        string restartText = restartBlock.ToString();
        Expect(restartText.IndexOf("sc stop", StringComparison.OrdinalIgnoreCase) >= 0
            && restartText.IndexOf("sc start", StringComparison.OrdinalIgnoreCase) >= 0,
            "the whole-group restart does not stop and start the Service");
        Expect(restartText.IndexOf("NG_SERVICE", StringComparison.Ordinal) >= 0
            && restartText.IndexOf("NG_OVERLAY", StringComparison.Ordinal) >= 0
            && restartText.IndexOf("NG_GUARD", StringComparison.Ordinal) >= 0,
            "the whole-group restart does not cover Service + Guard + Overlay");
        Expect(restartText.IndexOf("taskkill", StringComparison.OrdinalIgnoreCase) >= 0,
            "the whole-group restart does not kill the running Guard/Overlay processes");

        // A service restart recreates the supervisor bundle over the CURRENT credential: the
        // stopped latch is cleared, so the next StartSupervisor builds a NEW bundle (the
        // reprovisioned deviceId cannot survive in the old bundle).
        Expect(Field(typeof(WatchV1ServiceWatch), "_supervisor") == null,
            "the supervisor latch was running before the test");
        WatchV1ServiceWatch.StopSupervisor();
        Expect(Field(typeof(WatchV1ServiceWatch), "_supervisor") == null,
            "StopSupervisor left the supervisor latch set (a restart would not recreate the bundle)");
        Console.WriteLine("PASS Rollout_EnableRestartsWholeBundle");
    }

    /// <summary>
    /// The downgrade flow invalidates the capability markers and returns all three components to
    /// the Legacy channels: the invalidation deletes BOTH marker files, a stale re-enable with
    /// the flag but no markers stays Legacy, protocol-1 markers stay Legacy, and a local
    /// legacy wire resolves the consumers back to Legacy mode.
    /// </summary>
    private static void Rollout_DowngradeInvalidatesConsumerMarkers()
    {
        string auditDir = Path.Combine(Path.GetTempPath(), "ng-guard-downgrade-" + Guid.NewGuid().ToString("N"));
        TempDirs.Add(auditDir);
        Directory.CreateDirectory(auditDir);
        try
        {
            // Enabled state: protocol-2 markers + the flag.
            WatchV1ConsumerCapability.WriteMarker(auditDir, WatchV1ConsumerCapability.GuardComponent);
            WatchV1ConsumerCapability.WriteMarker(auditDir, WatchV1ConsumerCapability.OverlayComponent);
            Expect(WatchV1ServiceBundleGate.Evaluate(true, auditDir), "the enabled state did not pass the gate");

            // The downgrade invalidation deletes BOTH marker files.
            WatchV1ConsumerCapability.InvalidateMarkers(auditDir);
            Expect(!File.Exists(Path.Combine(auditDir, WatchV1ConsumerCapability.GuardMarkerFileName)),
                "the downgrade left the guard capability marker behind");
            Expect(!File.Exists(Path.Combine(auditDir, WatchV1ConsumerCapability.OverlayMarkerFileName)),
                "the downgrade left the overlay capability marker behind");
            // A stale re-enable (the flag set again, no markers) stays Legacy.
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "a re-enable over invalidated markers passed the bundle gate");
            // Stale protocol-1 markers (an old build restored over the new markers) stay Legacy.
            File.WriteAllText(Path.Combine(auditDir, WatchV1ConsumerCapability.GuardMarkerFileName),
                "policyWatchV1 1 guard\n", new UTF8Encoding(false));
            File.WriteAllText(Path.Combine(auditDir, WatchV1ConsumerCapability.OverlayMarkerFileName),
                "policyWatchV1 1 overlay\n", new UTF8Encoding(false));
            Expect(!WatchV1ServiceBundleGate.Evaluate(true, auditDir),
                "protocol-1 markers passed the bundle gate after a downgrade");

            // The components return to the Legacy channels: a legacy local wire resolves Legacy.
            MemoryStore store = new MemoryStore();
            store.Save(LegacyWire("screenshot_policy=audit\nopacity=80\npolicy_id=pol-x\npolicy_rev=4\n"));
            WatchV1CacheReader reader = new WatchV1CacheReader(store, LocalPolicyKey());
            Expect(WatchV1BundleGate.ResolveConsumerMode(reader) == WatchV1BundleMode.Legacy,
                "a downgraded (legacy) local wire did not resolve the consumers back to Legacy");

            // The installer carries the downgrade flow: clear the flag, invalidate the markers,
            // restart the whole bundle - in that order.
            string installPath = RepoFile("templates\\install.cmd");
            string install = null;
            try { install = File.ReadAllText(installPath, Encoding.UTF8); }
            catch (DecoderFallbackException) { install = File.ReadAllText(installPath, Encoding.Default); }
            string[] lines = install.Split('\n');
            int downgradeLabel = -1;
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].Trim('\r').StartsWith(":WATCH_DOWNGRADE", StringComparison.Ordinal))
                {
                    downgradeLabel = i;
                    break;
                }
            }
            Expect(downgradeLabel >= 0, "install.cmd does not carry the Watch downgrade block");
            StringBuilder downgradeBlock = new StringBuilder();
            for (int i = downgradeLabel; i < lines.Length; i++)
            {
                string line = lines[i].Trim('\r');
                if (i > downgradeLabel && line.StartsWith(":WATCH_", StringComparison.Ordinal)) break;
                downgradeBlock.Append(line).Append('\n');
                if (line.IndexOf("goto :eof", StringComparison.OrdinalIgnoreCase) >= 0) break;
            }
            string downgradeText = downgradeBlock.ToString();
            Expect(downgradeText.IndexOf("reg delete", StringComparison.OrdinalIgnoreCase) >= 0
                && downgradeText.IndexOf("WatchV1BundleEnabled", StringComparison.Ordinal) >= 0,
                "the downgrade block does not clear the enablement flag");
            Expect(downgradeText.IndexOf("del ", StringComparison.OrdinalIgnoreCase) >= 0
                && downgradeText.IndexOf("watch_v1_guard.cap", StringComparison.Ordinal) >= 0
                && downgradeText.IndexOf("watch_v1_overlay.cap", StringComparison.Ordinal) >= 0,
                "the downgrade block does not delete both capability marker files");
            Expect(downgradeText.IndexOf("call :WATCH_RESTART_BUNDLE", StringComparison.Ordinal) >= 0,
                "the downgrade block does not restart the whole bundle back onto the legacy channels");
            // The flag clear precedes the marker deletion (the gate never re-enables while the
            // flag is off; the markers only guard a later re-enable).
            int flagClearAt = -1;
            int markerDeleteAt = -1;
            for (int i = downgradeLabel; i < lines.Length; i++)
            {
                string line = lines[i].Trim('\r');
                if (flagClearAt < 0 && line.IndexOf("reg delete", StringComparison.OrdinalIgnoreCase) >= 0
                    && line.IndexOf("WatchV1BundleEnabled", StringComparison.Ordinal) >= 0)
                    flagClearAt = i;
                if (markerDeleteAt < 0 && line.IndexOf("del ", StringComparison.OrdinalIgnoreCase) >= 0
                    && line.IndexOf(".cap", StringComparison.Ordinal) >= 0)
                    markerDeleteAt = i;
            }
            Expect(flagClearAt >= 0 && markerDeleteAt >= 0 && flagClearAt < markerDeleteAt,
                "the downgrade order changed: the flag must clear before the markers are invalidated");
        }
        finally
        {
            try { Directory.Delete(auditDir, true); } catch { }
            TempDirs.Remove(auditDir);
        }
        Console.WriteLine("PASS Rollout_DowngradeInvalidatesConsumerMarkers");
    }

    /// <summary>
    /// Final close-out (D1/D1b regression lock, fixed in e562c1f): cmd parses a parenthesized
    /// block's TEXT even when the condition is false, so a RAW unescaped `)` inside an `echo`
    /// line INSIDE a multi-line block terminates the block early and kills the whole batch chain
    /// (`此时不应有 。` - the /provision-watch path died on exactly this shape at :625/:643/:679/:685,
    /// unreachable-negative branches included, so every machine failed provisioning). The scan
    /// mirrors the parser's block shape: a trimmed line ending with `(` opens a multi-line block,
    /// a lone `)` closes it (single-line `(...)` constructs are ignored); `rem` comment lines and
    /// `echo` lines OUTSIDE blocks are never flagged (a top-level paren is legal cmd); inside a
    /// block, every `)` on an echo line must be caret-escaped (`^)`) or absent.
    /// </summary>
    private static void InstallCmd_EchoLinesInsideBlocksHaveNoRawCloseParen()
    {
        string installPath = RepoFile("templates\\install.cmd");
        string install = null;
        try { install = File.ReadAllText(installPath, Encoding.UTF8); }
        catch (DecoderFallbackException) { install = File.ReadAllText(installPath, Encoding.Default); }
        string[] lines = install.Split('\n');
        int depth = 0;
        List<string> violations = new List<string>();
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r').Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("rem", StringComparison.OrdinalIgnoreCase)) continue;   // comment lines
            bool opens = line[line.Length - 1] == '(';                    // multi-line block open
            bool closes = line[0] == ')';                                // starts by closing a block
            if (!opens && !closes && depth > 0
                && line.StartsWith("echo", StringComparison.OrdinalIgnoreCase))
            {
                for (int c = 0; c < line.Length; c++)
                {
                    if (line[c] != ')') continue;
                    bool escaped = c > 0 && line[c - 1] == '^';
                    if (!escaped)
                    {
                        violations.Add((i + 1).ToString(CultureInfo.InvariantCulture) + ": " + line);
                        break;
                    }
                }
            }
            // A `) else (` line closes one block and reopens another (net zero).
            if (closes && depth > 0) depth--;
            if (opens) depth++;
        }
        Expect(depth == 0, "the block scan lost its depth balance: install.cmd has an unclosed block");
        Expect(violations.Count == 0,
            "install.cmd has echo lines inside parenthesized blocks carrying a RAW unescaped ')' - cmd parses block text even when the branch is skipped, so the whole batch chain dies on this shape (D1/D1b, fixed in e562c1f): "
            + string.Join(" | ", violations.ToArray()));
        Console.WriteLine("PASS InstallCmd_EchoLinesInsideBlocksHaveNoRawCloseParen");
    }

    // ===================== Task 4: install/export/diagnose/uninstall =====================

    /// <summary>Reads a delivery .cmd script (UTF-8 first, then the system code page - the GBK templates).</summary>
    private static string ReadScript(string path)
    {
        try { return File.ReadAllText(path, Encoding.UTF8); }
        catch (DecoderFallbackException) { return File.ReadAllText(path, Encoding.Default); }
    }

    /// <summary>Extracts one label-delimited section of a cmd script (all assertions are ASCII-only).</summary>
    private static string ScriptSection(string script, string startMarker, string endMarker)
    {
        int start = script.IndexOf(startMarker, StringComparison.Ordinal);
        Expect(start >= 0, "the script does not contain the section marker " + startMarker);
        int end = script.IndexOf(endMarker, start + startMarker.Length, StringComparison.Ordinal);
        if (end < 0) end = script.Length;
        return script.Substring(start, end - start);
    }

    /// <summary>
    /// The D1/D1b block scan (see InstallCmd_EchoLinesInsideBlocksHaveNoRawCloseParen) over any
    /// cmd script: returns the final block depth and appends "script:line: text" for every echo
    /// line inside a parenthesized block carrying a RAW unescaped ')'.
    /// </summary>
    private static int ScanBatchBlocksForRawEchoCloseParen(string content, string name, List<string> violations)
    {
        string[] lines = content.Split('\n');
        int depth = 0;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r').Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("rem", StringComparison.OrdinalIgnoreCase)) continue;
            bool opens = line[line.Length - 1] == '(';
            bool closes = line[0] == ')';
            if (!opens && !closes && depth > 0
                && line.StartsWith("echo", StringComparison.OrdinalIgnoreCase))
            {
                for (int c = 0; c < line.Length; c++)
                {
                    if (line[c] != ')') continue;
                    bool escaped = c > 0 && line[c - 1] == '^';
                    if (!escaped)
                    {
                        violations.Add(name + ":" + (i + 1).ToString(CultureInfo.InvariantCulture) + ": " + line);
                        break;
                    }
                }
            }
            if (closes && depth > 0) depth--;
            if (opens) depth++;
        }
        return depth;
    }

    /// <summary>The script text with rem/:: comment lines removed (content assertions).</summary>
    private static string StripComments(string script)
    {
        string[] lines = script.Split('\n');
        StringBuilder kept = new StringBuilder();
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r').Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("rem", StringComparison.OrdinalIgnoreCase)) continue;
            if (line.StartsWith("::")) continue;
            kept.Append(lines[i]).Append('\n');
        }
        return kept.ToString();
    }

    /// <summary>
    /// True when NO line of the section creates, hardens or deletes the given path (echo text
    /// and comments mentioning the path are fine - only mkdir/icacls/cacls/rd/md are not).
    /// </summary>
    private static bool NoLineCreates(string section, string needle)
    {
        string[] lines = section.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.IndexOf(needle, StringComparison.Ordinal) < 0) continue;
            if (line.IndexOf("mkdir", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (line.IndexOf(" icacls ", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (line.IndexOf(" cacls ", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            if (line.IndexOf(" rd ", StringComparison.OrdinalIgnoreCase) >= 0) return false;
        }
        return true;
    }

    /// <summary>
    /// Task 4: the user-mode install defaults to %LOCALAPPDATA%\NetGuardWatermark (no data-drive
    /// probing, no pre-created evidence directories) and the admin install creates + hardens the
    /// machine vault (%ALLUSERSPROFILE%\NetGuard\Vault, SYSTEM+Administrators only) before the
    /// service starts, without pre-writing any per-user staging directory.
    /// </summary>
    private static void Install_UserModePrefersLocalAppDataAndAdminPathsRemainSecure()
    {
        string install = ReadScript(RepoFile("templates\\install.cmd"));
        string userBody = StripComments(ScriptSection(install, "\r\n:USER_BODY\r\n", "rem ================= Task 14"));
        string body = StripComments(ScriptSection(install, "\r\n:BODY\r\n", "\r\n:ROLLBACK"));

        // User mode: no data-drive probing, the default is %LOCALAPPDATA%\NetGuardWatermark.
        Expect(install.IndexOf("PickDrive user", StringComparison.Ordinal) < 0,
            "install.cmd still probes data drives for the USER-mode install (PickDrive user)");
        Expect(install.IndexOf("PD_SUFFIX=NetGuardWatermarkUser", StringComparison.Ordinal) < 0,
            "install.cmd still carries the user-mode data-drive directory name NetGuardWatermarkUser");
        Expect(userBody.IndexOf("LOCALAPPDATA%\\NetGuardWatermark", StringComparison.Ordinal) >= 0,
            "the user-mode body no longer defaults to %LOCALAPPDATA%\\NetGuardWatermark");
        Expect(install.IndexOf("call :PickDrive admin", StringComparison.Ordinal) >= 0,
            "the admin install no longer resolves its program directory via PickDrive admin");
        // User mode never pre-creates evidence directories (the retired data\screens /
        // data\Vault or the per-user staging root NetGuard\Evidence).
        Expect(userBody.IndexOf("data\\screens", StringComparison.Ordinal) < 0,
            "the user-mode install still pre-creates the retired data\\screens staging directory");
        Expect(userBody.IndexOf("data\\Vault", StringComparison.Ordinal) < 0,
            "the user-mode install still pre-creates the retired data\\Vault vault directory");
        Expect(NoLineCreates(userBody, "NetGuard\\Evidence"),
            "the user-mode install pre-writes the per-user evidence staging root");

        // Admin mode: creates and hardens the machine vault before the service starts.
        string vaultGrant = "icacls \"!MACHVAULT!\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F";
        int grantAt = body.IndexOf(vaultGrant, StringComparison.Ordinal);
        Expect(body.IndexOf("%ALLUSERSPROFILE%\\NetGuard\\Vault", StringComparison.Ordinal) >= 0 && grantAt >= 0,
            "the admin install does not create and harden the machine vault (ProgramData\\NetGuard\\Vault, SYSTEM+Administrators only)");
        int grantLineEnd = body.IndexOf("\n", grantAt, StringComparison.Ordinal);
        string grantLine = body.Substring(grantAt, grantLineEnd - grantAt);
        Expect(grantLine.IndexOf("*S-1-5-32-545", StringComparison.Ordinal) < 0,
            "the machine vault grant still includes the Users SID");
        int serviceStartAt = body.IndexOf("sc start \"!NG_SVCNAME!\"", StringComparison.Ordinal);
        Expect(serviceStartAt > grantAt,
            "the machine vault is not hardened before the service starts collecting evidence");
        // The admin install must not pre-create the retired in-install evidence directories
        // or any per-user staging root either.
        Expect(body.IndexOf("data\\screens", StringComparison.Ordinal) < 0
            && body.IndexOf("data\\Vault", StringComparison.Ordinal) < 0,
            "the admin install still pre-creates the retired data\\screens / data\\Vault directories");
        Expect(NoLineCreates(body, "NetGuard\\Evidence"),
            "the admin install pre-writes a per-user evidence staging root");
        Console.WriteLine("PASS Install_UserModePrefersLocalAppDataAndAdminPathsRemainSecure");
    }

    /// <summary>
    /// Task 4: the previous install root is captured as the migration source BEFORE the
    /// rollback exe check clears PREV_INSTALL, is written to MigrationSourcePath (both HKLM
    /// views) before InstallPath is overwritten, and the installer never clears the marker -
    /// only the service does after the whole legacy migration succeeded. The user mode records
    /// its old root into HKCU the same way, and no user-mode D-drive default remains.
    /// </summary>
    private static void Install_PreviousRootSavedForMigrationAndNoDefaultD()
    {
        string install = ReadScript(RepoFile("templates\\install.cmd"));
        string body = StripComments(ScriptSection(install, "\r\n:BODY\r\n", "\r\n:ROLLBACK"));
        string userBody = StripComments(ScriptSection(install, "\r\n:USER_BODY\r\n", "rem ================= Task 14"));

        // No data-drive default for the user-mode install: %LOCALAPPDATA% first,
        // %USERPROFILE% only as the fallback for a missing LOCALAPPDATA.
        Expect(userBody.IndexOf("if not defined DEST set \"DEST=%LOCALAPPDATA%\\NetGuardWatermark\"",
            StringComparison.Ordinal) >= 0,
            "the user-mode body does not default DEST to %LOCALAPPDATA%\\NetGuardWatermark first");
        Expect(userBody.IndexOf("%USERPROFILE%\\NetGuardWatermark", StringComparison.Ordinal) >= 0,
            "the user-mode body lost the %USERPROFILE% fallback for a missing LOCALAPPDATA");

        // The old install root is captured for migration BEFORE the rollback exe check
        // clears PREV_INSTALL.
        int captureAt = body.IndexOf("set \"MIG_SRC=!PREV_INSTALL!\"", StringComparison.Ordinal);
        int exeClearAt = body.IndexOf(
            "if not exist \"!PREV_INSTALL!\\!NG_SERVICE!\" set \"PREV_INSTALL=\"", StringComparison.Ordinal);
        Expect(captureAt >= 0 && exeClearAt > captureAt,
            "the migration source is not captured before the rollback exe check clears PREV_INSTALL");

        // MigrationSourcePath is written BEFORE the InstallPath reg add overwrites the old
        // root, in both views, and only when the old root differs from DEST.
        int migrationAt = body.IndexOf("MigrationSourcePath", StringComparison.Ordinal);
        int installPathAt = body.IndexOf(
            "reg add \"HKLM\\SOFTWARE\\NetGuard\" /v InstallPath", StringComparison.Ordinal);
        Expect(migrationAt >= 0 && installPathAt > migrationAt,
            "MigrationSourcePath is not recorded before InstallPath is overwritten");
        Expect(body.IndexOf(
            "reg add \"HKLM\\SOFTWARE\\NetGuard\" /v MigrationSourcePath /t REG_SZ /d \"!MIG_SRC!\" /f >nul 2>&1",
            StringComparison.Ordinal) >= 0,
            "the 64-bit view MigrationSourcePath write is missing");
        Expect(body.IndexOf(
            "reg add \"HKLM\\SOFTWARE\\NetGuard\" /v MigrationSourcePath /t REG_SZ /d \"!MIG_SRC!\" /f /reg:32 >nul 2>&1",
            StringComparison.Ordinal) >= 0,
            "the 32-bit view MigrationSourcePath write is missing");
        // Final review Minor: both sides of the comparison are trailing-backslash
        // normalized (MIG_DEST), so a same-root path with a trailing slash does not
        // produce a redundant MigrationSourcePath entry.
        Expect(body.IndexOf("set \"MIG_DEST=!DEST!\"", StringComparison.Ordinal) >= 0
            && body.IndexOf("if \"!MIG_DEST:~-1!\"==\"\\\" set \"MIG_DEST=!MIG_DEST:~0,-1!\"", StringComparison.Ordinal) >= 0
            && body.IndexOf("if /i not \"!MIG_SRC!\"==\"!MIG_DEST!\"", StringComparison.Ordinal) >= 0,
            "the migration source comparison does not normalize both sides via MIG_DEST");

        // The installer NEVER clears the marker (only the service does after full success):
        // every MigrationSourcePath line must be a comment or one of the reg add writes.
        string[] lines = install.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim('\r').Trim();
            if (line.IndexOf("MigrationSourcePath", StringComparison.Ordinal) < 0) continue;
            Expect(line.StartsWith("rem", StringComparison.OrdinalIgnoreCase)
                || line.StartsWith("::", StringComparison.Ordinal)
                || line.IndexOf("reg add", StringComparison.OrdinalIgnoreCase) >= 0,
                "install.cmd line " + (i + 1).ToString(CultureInfo.InvariantCulture)
                + " touches MigrationSourcePath outside the reg add write: " + line);
        }

        // The user mode records its old root into HKCU the same way.
        Expect(userBody.IndexOf("HKCU\\SOFTWARE\\NetGuard\" /v MigrationSourcePath", StringComparison.Ordinal) >= 0,
            "the user-mode install does not record its old root as HKCU MigrationSourcePath");
        // Final review Minor (targeted re-check): the USER-mode comparison normalizes both
        // sides too (UMIG_DEST), so a same-root /user /dest with a trailing backslash does
        // not write a redundant HKCU MigrationSourcePath.
        Expect(userBody.IndexOf("set \"UMIG_DEST=!DEST!\"", StringComparison.Ordinal) >= 0
            && userBody.IndexOf("if \"!UMIG_DEST:~-1!\"==\"\\\" set \"UMIG_DEST=!UMIG_DEST:~0,-1!\"", StringComparison.Ordinal) >= 0
            && userBody.IndexOf("if /i not \"!UMIG_SRC!\"==\"!UMIG_DEST!\"", StringComparison.Ordinal) >= 0,
            "the user-mode HKCU MigrationSourcePath comparison does not normalize both sides via UMIG_DEST");
        Console.WriteLine("PASS Install_PreviousRootSavedForMigrationAndNoDefaultD");
    }

    /// <summary>
    /// Final review Critical/Minor (installer side): install.cmd takes ownership of
    /// ProgramData\NetGuard and hardens it BEFORE creating the vault, aborting
    /// (never starting the service or the evidence move) when the takeover fails or
    /// a reparse point is detected; uninstall.cmd prints the MigrationSourcePath
    /// old root before deleting the HKLM NetGuard key so leftovers stay locatable.
    /// </summary>
    private static void Install_ParentTakeoverAndNormStayAligned()
    {
        string install = ReadScript(RepoFile("templates\\install.cmd"));
        string body = StripComments(ScriptSection(install, "\r\n:BODY\r\n", "\r\n:ROLLBACK"));

        // The ProgramData\NetGuard parent takeover: ownership + inheritance cut +
        // SYSTEM/Administrators only, and it precedes the vault hardening.
        string parentTakeowner = "icacls \"%ALLUSERSPROFILE%\\NetGuard\" /setowner *S-1-5-18";
        string parentGrant = "icacls \"%ALLUSERSPROFILE%\\NetGuard\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F";
        string vaultGrant = "icacls \"!MACHVAULT!\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F";
        int takeownerAt = body.IndexOf(parentTakeowner, StringComparison.Ordinal);
        int parentGrantAt = body.IndexOf(parentGrant, StringComparison.Ordinal);
        int vaultGrantAt = body.IndexOf(vaultGrant, StringComparison.Ordinal);
        Expect(takeownerAt >= 0 && parentGrantAt >= 0,
            "install.cmd does not take ownership of and harden %ALLUSERSPROFILE%\\NetGuard before the machine vault");
        Expect(vaultGrantAt > parentGrantAt,
            "the machine vault is hardened before the ProgramData\\NetGuard parent takeover");
        // A failing takeover (or a detected reparse point) aborts BEFORE the service is
        // created/started: no move, evidence stays staged.
        int abortAt = body.IndexOf("goto :VAULT_ACL_FAILED", StringComparison.Ordinal);
        int serviceStartAt = body.IndexOf("sc start \"!NG_SVCNAME!\"", StringComparison.Ordinal);
        Expect(abortAt >= 0 && serviceStartAt > abortAt
            && body.IndexOf(":VAULT_ACL_FAILED", StringComparison.Ordinal) >= 0,
            "a failing vault parent takeover does not abort before the service starts");
        Expect(body.IndexOf("if \"!VAULT_SKIP!\"==\"1\" goto :VAULT_ACL_FAILED", StringComparison.Ordinal) >= 0,
            "a detected reparse point at the vault path no longer aborts the install");
        // Final review Minor (targeted re-check): the NetGuard parent is created and taken
        // over BEFORE the machine vault is created inside it - the vault must never exist
        // inside a not-yet-hardened parent, and a failing parent takeover aborts first.
        int parentMkdirAt = body.IndexOf("mkdir \"%ALLUSERSPROFILE%\\NetGuard\"", StringComparison.Ordinal);
        int vaultMkdirAt = body.IndexOf("mkdir \"!MACHVAULT!\"", StringComparison.Ordinal);
        int vaultCreateGateAt = body.IndexOf("if \"!VAULT_ACL_OK!\"==\"0\" goto :VAULT_ACL_FAILED", StringComparison.Ordinal);
        Expect(parentMkdirAt >= 0 && takeownerAt > parentMkdirAt,
            "install.cmd does not take ownership of the NetGuard parent right after creating it");
        Expect(vaultCreateGateAt > takeownerAt && vaultMkdirAt > vaultCreateGateAt,
            "install.cmd creates the machine vault before the parent takeover has been verified");
        Expect(vaultGrantAt > vaultMkdirAt,
            "install.cmd hardens the machine vault before creating it");
        int exitAt = body.IndexOf("exit /b 11", abortAt, StringComparison.Ordinal);
        Expect(exitAt >= 0 && exitAt < body.IndexOf("echo [2/7]", StringComparison.Ordinal),
            "the vault takeover failure does not abort at the directory step with exit code 11");

        // uninstall.cmd prints the MigrationSourcePath old root BEFORE deleting the
        // HKLM NetGuard key (leftover evidence stays locatable after the uninstall).
        string uninstall = ReadScript(RepoFile("templates\\uninstall.cmd"));
        int queryAt = uninstall.IndexOf("reg query \"HKLM\\SOFTWARE\\NetGuard\" /v MigrationSourcePath", StringComparison.Ordinal);
        int keyDeleteAt = uninstall.IndexOf("reg delete \"HKLM\\SOFTWARE\\NetGuard\" /f", StringComparison.Ordinal);
        Expect(queryAt >= 0 && keyDeleteAt > queryAt,
            "uninstall.cmd deletes the HKLM NetGuard key without printing MigrationSourcePath first");
        Console.WriteLine("PASS Install_ParentTakeoverAndNormStayAligned");
    }

    /// <summary>
    /// Task 4: all four delivery scripts keep the D1/D1b block shape (no RAW ')' in echo
    /// lines inside parenthesized blocks, blocks balanced), and README.md / 使用手册.md
    /// document the current storage model: the per-user staging directory, the machine
    /// vault, the ~3 second staging deletion window, the honest user-mode limitation
    /// (evidence the user can delete) and the MigrationSourcePath migration rule.
    /// </summary>
    private static void Install_BatchParenthesesAndEvidenceDocsStayConsistent()
    {
        string[] scripts = new string[] {
            "templates\\install.cmd", "templates\\export_shots.cmd",
            "templates\\diagnose.cmd", "templates\\uninstall.cmd"
        };
        List<string> violations = new List<string>();
        for (int s = 0; s < scripts.Length; s++)
        {
            int depth = ScanBatchBlocksForRawEchoCloseParen(ReadScript(RepoFile(scripts[s])), scripts[s], violations);
            Expect(depth == 0, scripts[s] + " has an unclosed parenthesized block");
        }
        Expect(violations.Count == 0,
            "delivery scripts have echo lines inside parenthesized blocks carrying a RAW unescaped ')' - cmd parses block text even when the branch is skipped, so the whole batch chain dies on this shape: "
            + string.Join(" | ", violations.ToArray()));

        string[] docs = new string[] { "README.md", "使用手册.md" };
        for (int d = 0; d < docs.Length; d++)
        {
            string doc = File.ReadAllText(RepoFile(docs[d]), Encoding.UTF8);
            Expect(doc.IndexOf("NetGuard\\Evidence\\Staging", StringComparison.Ordinal) >= 0,
                docs[d] + " does not document the per-user evidence staging directory");
            Expect(doc.IndexOf("NetGuard\\Vault", StringComparison.Ordinal) >= 0,
                docs[d] + " does not document the machine vault directory");
            Expect(doc.IndexOf("LOCALAPPDATA%\\NetGuardWatermark", StringComparison.Ordinal) >= 0,
                docs[d] + " does not document the user-mode default install directory");
            Expect(doc.IndexOf("约 3 秒", StringComparison.Ordinal) >= 0,
                docs[d] + " does not state the staging deletion window (about 3 seconds)");
            Expect(doc.IndexOf("用户可删除", StringComparison.Ordinal) >= 0,
                docs[d] + " does not state honestly that user-mode evidence can be deleted by the user");
            Expect(doc.IndexOf("MigrationSourcePath", StringComparison.Ordinal) >= 0,
                docs[d] + " does not document the migration source rule");
        }
        Console.WriteLine("PASS Install_BatchParenthesesAndEvidenceDocsStayConsistent");
    }

    private static int Main(string[] args)
    {
        string root;
        string suite;
        string filter;
        if (ParseArguments(args, out root, out suite, out filter) != 0)
            return 2;
        if (root != null)
            Console.WriteLine("Guard test bundle root (informational): " + root);

        List<TestEntry> tests = RegisteredTests();
        List<TestEntry> selected = new List<TestEntry>();
        if (SelectTests(tests, suite, filter, selected) != 0)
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
