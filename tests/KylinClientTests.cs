using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NetGuard.Kylin;

/// <summary>
/// Isolated net8 Kylin core tests. Every filesystem fixture lives below a fresh
/// temporary NG_INSTALL_ROOT/HOME pair. Windows permission checks observe only
/// the requested POSIX mode through a fake; they are not POSIX ACL evidence.
/// </summary>
internal static class KylinClientTests
{
    private const string CredentialSentinel = "kylin-test-credential-sentinel-not-a-secret";
    private const string ExpectedSafeBaseline =
        "policy_id=pol-local-safe-baseline\n" +
        "policy_rev=0\n" +
        "policy_hash=\n" +
        "watch_state=safe-baseline\n";

    private sealed class TestEntry
    {
        internal readonly string Name;
        internal readonly Action Body;

        internal TestEntry(string name, Action body)
        {
            Name = name;
            Body = body;
        }
    }

    private sealed class PermissionRequest
    {
        internal string Path;
        internal int Mode;
    }

    private sealed class FakePosixPermissions : IPosixPermissions
    {
        internal readonly List<PermissionRequest> Requests = new List<PermissionRequest>();
        internal bool FailNextTemporaryWrite;

        public void SetMode(string path, int mode)
        {
            if (FailNextTemporaryWrite && path.EndsWith(".tmp", StringComparison.Ordinal))
            {
                FailNextTemporaryWrite = false;
                throw new IOException("injected chmod failure");
            }
            Requests.Add(new PermissionRequest { Path = path, Mode = mode });
        }
    }

    private sealed class GatedPosixPermissions : IPosixPermissions, IDisposable
    {
        private readonly bool _blockTemporaryWrite;
        internal readonly ManualResetEventSlim TemporaryWriteEntered = new ManualResetEventSlim(false);
        internal readonly ManualResetEventSlim ReleaseTemporaryWrite = new ManualResetEventSlim(false);

        internal GatedPosixPermissions(bool blockTemporaryWrite)
        {
            _blockTemporaryWrite = blockTemporaryWrite;
        }

        public void SetMode(string path, int mode)
        {
            Expect(mode == KylinPolicyStore.CredentialMode, "gated credential write requested a mode other than 0600");
            if (!path.EndsWith(".tmp", StringComparison.Ordinal)) return;
            TemporaryWriteEntered.Set();
            if (_blockTemporaryWrite && !ReleaseTemporaryWrite.Wait(10000))
                throw new IOException("timed out waiting to release the gated credential write");
        }

        public void Dispose()
        {
            TemporaryWriteEntered.Dispose();
            ReleaseTemporaryWrite.Dispose();
        }
    }

    private sealed class IsolatedInstall : IDisposable
    {
        private readonly string _tempRoot;
        private readonly string _oldInstallRoot;
        private readonly string _oldHome;
        private readonly string _oldUserProfile;
        private readonly string _oldSessionType;

        internal IsolatedInstall()
        {
            _tempRoot = Path.Combine(Path.GetTempPath(), "NetGuardKylinTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_tempRoot);
            InstallRoot = Path.Combine(_tempRoot, "install-root");
            Home = Path.Combine(_tempRoot, "home", "alice");
            PackageRoot = Path.Combine(_tempRoot, "public-package");
            _oldInstallRoot = Environment.GetEnvironmentVariable("NG_INSTALL_ROOT");
            _oldHome = Environment.GetEnvironmentVariable("HOME");
            _oldUserProfile = Environment.GetEnvironmentVariable("USERPROFILE");
            _oldSessionType = Environment.GetEnvironmentVariable("XDG_SESSION_TYPE");
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", InstallRoot);
            Environment.SetEnvironmentVariable("HOME", Home);
            Environment.SetEnvironmentVariable("USERPROFILE", Path.Combine(_tempRoot, "systemprofile"));
            Environment.SetEnvironmentVariable("XDG_SESSION_TYPE", "x11");
        }

        internal string InstallRoot { get; private set; }
        internal string Home { get; private set; }
        internal string PackageRoot { get; private set; }
        internal string TempRoot { get { return _tempRoot; } }

        public void Dispose()
        {
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", _oldInstallRoot);
            Environment.SetEnvironmentVariable("HOME", _oldHome);
            Environment.SetEnvironmentVariable("USERPROFILE", _oldUserProfile);
            Environment.SetEnvironmentVariable("XDG_SESSION_TYPE", _oldSessionType);
            try { Directory.Delete(_tempRoot, true); } catch { }
        }
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static T ExpectThrows<T>(Action body, string message) where T : Exception
    {
        try { body(); }
        catch (T ex) { return ex; }
        catch (Exception ex)
        {
            throw new Exception(message + " Actual exception: " + ex.GetType().Name);
        }
        throw new Exception(message + " No exception was thrown.");
    }

    private static bool SameBytes(byte[] left, byte[] right)
    {
        if (left == null || right == null || left.Length != right.Length) return false;
        for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
        return true;
    }

    private static bool IsWithin(string candidate, string parent)
    {
        string fullCandidate = Path.GetFullPath(candidate);
        string fullParent = Path.GetFullPath(parent)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(fullParent, StringComparison.OrdinalIgnoreCase);
    }

    private static void ExpectCapabilities(KylinCapabilities actual, string os, string architecture,
        string displayServer, bool supported, bool degraded, string reason)
    {
        Expect(actual.OS == os, "capability OS mismatch: " + actual.OS);
        Expect(actual.Arch == architecture, "capability architecture mismatch: " + actual.Arch);
        Expect(actual.DisplayServer == displayServer, "capability display mismatch: " + actual.DisplayServer);
        Expect(actual.Supported == supported, "capability Supported mismatch for " + architecture + "/" + displayServer);
        Expect(actual.Degraded == degraded, "capability Degraded mismatch for " + architecture + "/" + displayServer);
        Expect(actual.Reason == reason, "capability Reason mismatch: " + actual.Reason);
        Expect(!actual.WdaEffective, "WDA must remain ineffective on every capability report");
    }

    private static void ExpectNoTemporaryFiles(string directory)
    {
        if (!Directory.Exists(directory)) return;
        string[] files = Directory.GetFiles(directory, "*.tmp", SearchOption.TopDirectoryOnly);
        Expect(files.Length == 0, "atomic write left a temporary file behind");
    }

    private static void Kylin_CapabilitiesRejectLoongArchAndWayland()
    {
        ExpectCapabilities(KylinCapabilities.Probe("linux", "Arm64", "X11"),
            "linux", "arm64", "x11", true, false, "");
        ExpectCapabilities(KylinCapabilities.Probe("Kylin", "X64", "x11"),
            "kylin", "x64", "x11", true, false, "");
        ExpectCapabilities(KylinCapabilities.Probe("linux", "LoongArch64", "X11"),
            "linux", "loongarch64", "x11", false, true, "unsupported-architecture");
        ExpectCapabilities(KylinCapabilities.Probe("linux", "MIPS64EL", "x11"),
            "linux", "mips64el", "x11", false, true, "unsupported-architecture");
        ExpectCapabilities(KylinCapabilities.Probe("linux", "arm64", "Wayland"),
            "linux", "arm64", "wayland", true, true, "wayland-degraded");

        string[] missingArchitectures = new string[] { null, "", " \t " };
        for (int i = 0; i < missingArchitectures.Length; i++)
        {
            ExpectCapabilities(KylinCapabilities.Probe("linux", missingArchitectures[i], "x11"),
                "linux", "unknown", "x11", false, true, "unsupported-architecture");
        }

        string[] unknownDisplays = new string[] { null, "", " \t ", "mir", "TTY" };
        string[] normalizedDisplays = new string[] { "unknown", "unknown", "unknown", "mir", "tty" };
        for (int i = 0; i < unknownDisplays.Length; i++)
        {
            ExpectCapabilities(KylinCapabilities.Probe("linux", "x64", unknownDisplays[i]),
                "linux", "x64", normalizedDisplays[i], true, true, "display-server-degraded");
        }
    }

    private static void Kylin_PolicyStoreAtomicWriteAndCredentialAcl()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            store.SavePolicy("policy-one");
            store.SavePolicy("policy-two");

            Expect(store.LoadPolicy() == "policy-two", "the last atomic policy replacement was not visible");
            Expect(File.Exists(store.CredentialPath), "the provisioned credential was not stored in the machine root");
            Expect(permissions.Requests.Count >= 2, "credential creation did not request POSIX modes");
            bool finalCredentialMode = false;
            for (int i = 0; i < permissions.Requests.Count; i++)
            {
                Expect(permissions.Requests[i].Mode == 384, "a credential write requested a mode other than 0600");
                if (permissions.Requests[i].Path == store.CredentialPath) finalCredentialMode = true;
            }
            Expect(finalCredentialMode, "0600 was not requested for the final credential path");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            ExpectNoTemporaryFiles(store.MachineDataRoot);
        }
    }

    private static void Kylin_UserAndMachineRootsNeverUseSystemProfile()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            string expectedConfig = Path.Combine(isolated.InstallRoot, "etc", "netguard");
            string expectedData = Path.Combine(isolated.InstallRoot, "var", "lib", "netguard");
            string expectedUser = Path.Combine(isolated.Home, ".local", "share", "netguard");
            Expect(store.MachineConfigRoot == expectedConfig, "NG_INSTALL_ROOT did not override the machine config root");
            Expect(store.MachineDataRoot == expectedData, "NG_INSTALL_ROOT did not override the machine data root");
            Expect(store.UserDataRoot == expectedUser, "the user data root did not come from the isolated HOME");
            Expect(store.UserStagingRoot == Path.Combine(expectedUser, "staging"), "user staging was not separated");
            Expect(!IsWithin(store.UserDataRoot, store.MachineDataRoot), "user data escaped into the machine data root");
            Expect(!IsWithin(store.UserDataRoot, store.MachineConfigRoot), "user data escaped into the machine config root");

            string[] paths = new string[]
            {
                store.MachineConfigRoot, store.MachineDataRoot, store.UserDataRoot, store.UserStagingRoot
            };
            for (int i = 0; i < paths.Length; i++)
                Expect(paths[i].IndexOf("systemprofile", StringComparison.OrdinalIgnoreCase) < 0,
                    "a Kylin path used the Windows systemprofile directory");

            ExpectThrows<InvalidOperationException>(
                () => new KylinPolicyStore(new FakePosixPermissions(), Path.Combine(isolated.TempRoot, "systemprofile", "alice")),
                "an explicit systemprofile user root was accepted");

            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", isolated.Home);
            ExpectThrows<InvalidOperationException>(() => new KylinPolicyStore(new FakePosixPermissions()),
                "machine roots inside the resolved HOME were accepted");
            Environment.SetEnvironmentVariable("NG_INSTALL_ROOT", isolated.InstallRoot);
        }
    }

    private static void Kylin_PackageContainsNoSecret()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            store.SavePolicy("policy_id=public-policy\n");
            store.ExportPublicPackage(isolated.PackageRoot);

            string[] files = Directory.GetFiles(isolated.PackageRoot, "*", SearchOption.AllDirectories);
            Expect(files.Length == 1, "the public package contained unexpected files");
            Expect(Path.GetFileName(files[0]) == "policy.cache", "the public package did not contain exactly the public policy");
            for (int i = 0; i < files.Length; i++)
            {
                string text = File.ReadAllText(files[i], Encoding.UTF8);
                Expect(text.IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0,
                    "the public package leaked the credential sentinel");
            }
            Expect(!File.Exists(Path.Combine(isolated.PackageRoot, Path.GetFileName(store.CredentialPath))),
                "the public package contained the credential file");
        }
    }

    private static void Kylin_PackagePublicationFailureCleansTemporaryFiles()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_PackagePublicationFailureCleansTemporaryFiles requires Windows replace semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            string policy = "policy_id=public-policy\npolicy_hash=" + new string('p', 32 * 1024 * 1024) + "\n";
            store.SavePolicy(policy);
            string destination = Path.Combine(isolated.PackageRoot, "policy.cache");
            ManualResetEventSlim blockerReady = new ManualResetEventSlim(false);
            ManualResetEventSlim destinationHeld = new ManualResetEventSlim(false);
            ManualResetEventSlim releaseDestination = new ManualResetEventSlim(false);
            ManualResetEventSlim stopBlocker = new ManualResetEventSlim(false);
            FileStream heldDestination = null;
            Exception blockerFailure = null;
            Thread blocker = new Thread(() =>
            {
                blockerReady.Set();
                try
                {
                    while (!stopBlocker.IsSet)
                    {
                        if (Directory.Exists(isolated.PackageRoot)
                            && Directory.GetFiles(isolated.PackageRoot, "*.tmp", SearchOption.TopDirectoryOnly).Length != 0)
                        {
                            heldDestination = new FileStream(
                                destination, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                            destinationHeld.Set();
                            releaseDestination.Wait(10000);
                            return;
                        }
                        Thread.Sleep(1);
                    }
                }
                catch (Exception ex)
                {
                    blockerFailure = ex;
                    destinationHeld.Set();
                }
            });
            blocker.IsBackground = true;

            Exception exportFailure = null;
            bool reachedTemporaryPublication = false;
            try
            {
                blocker.Start();
                Expect(blockerReady.Wait(2000), "the package replacement blocker did not start");
                try { store.ExportPublicPackage(isolated.PackageRoot); }
                catch (Exception ex) { exportFailure = ex; }
                reachedTemporaryPublication = destinationHeld.Wait(2000);
            }
            finally
            {
                stopBlocker.Set();
                releaseDestination.Set();
                if (blocker.IsAlive) blocker.Join(5000);
                if (heldDestination != null) heldDestination.Dispose();
                blockerReady.Dispose();
                destinationHeld.Dispose();
                releaseDestination.Dispose();
                stopBlocker.Dispose();
            }

            Expect(reachedTemporaryPublication, "export never created a same-directory temporary publication file");
            Expect(blockerFailure == null, "the package replacement blocker failed: " + blockerFailure);
            Expect(exportFailure is IOException || exportFailure is UnauthorizedAccessException,
                "export did not fail at the locked policy.cache replacement");
            Expect(new FileInfo(destination).Length == 0, "export damaged the pre-existing destination placeholder");
            ExpectNoTemporaryFiles(isolated.PackageRoot);

            File.Delete(destination);
            store.ExportPublicPackage(isolated.PackageRoot);
            Expect(File.ReadAllText(destination, Encoding.UTF8) == policy,
                "export did not recover after the replacement failure");
            ExpectNoTemporaryFiles(isolated.PackageRoot);
        }
    }

    private static void Kylin_MissingCredentialUsesSafeBaselineWithoutWatch()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            Expect(!store.HasProvisionedCredential, "a default credential appeared in an empty install root");
            Expect(!store.CanEnterWatch, "an unprovisioned client was allowed to enter Watch");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                "missing credentials did not select the independent exact SafeBaseline fields");
            Expect(store.LoadPolicy().IndexOf("credential", StringComparison.OrdinalIgnoreCase) < 0
                && store.LoadPolicy().IndexOf("device_id", StringComparison.OrdinalIgnoreCase) < 0
                && store.LoadPolicy().IndexOf("v1", StringComparison.OrdinalIgnoreCase) < 0,
                "SafeBaseline contained credential or v1 identity material");

            store.SavePolicy("previous-user-policy");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                "an unprovisioned client consumed cached policy instead of SafeBaseline");
            Expect(!store.CanEnterWatch, "a cached policy substituted for provisioning");
            Expect(!File.Exists(store.CredentialPath), "a policy write generated a credential");
        }
    }

    private static void Kylin_InvalidUtf8PolicyUsesSafeBaseline()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Directory.CreateDirectory(store.MachineDataRoot);
            File.WriteAllBytes(store.PolicyPath, new byte[] { 0x70, 0x6f, 0x6c, 0x69, 0x63, 0x79, 0x3d, 0xff });
            Expect(store.HasProvisionedCredential, "the invalid UTF8 fixture lost its credential");
            Expect(store.LoadPolicy() == ExpectedSafeBaseline,
                "a credential-present invalid UTF8 policy did not fail closed to SafeBaseline");
            Expect(store.CanEnterWatch, "the invalid policy changed the independent provisioning gate");
        }
    }

    private static void Kylin_PolicyStoreSerializesSameProcessWriters()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        using (GatedPosixPermissions firstPermissions = new GatedPosixPermissions(true))
        using (GatedPosixPermissions secondPermissions = new GatedPosixPermissions(false))
        {
            KylinPolicyStore first = new KylinPolicyStore(firstPermissions);
            KylinPolicyStore second = new KylinPolicyStore(secondPermissions);
            Exception firstFailure = null;
            Exception secondFailure = null;
            ManualResetEventSlim secondStarted = new ManualResetEventSlim(false);
            Task firstWriter = null;
            Task secondWriter = null;
            bool firstEntered = false;
            bool secondCallStarted = false;
            bool secondCompletedEarly = false;
            bool secondEnteredEarly = false;
            bool writersDrained = false;
            try
            {
                firstWriter = Task.Run(() =>
                {
                    try { first.SaveCredential(Encoding.UTF8.GetBytes("first-credential")); }
                    catch (Exception ex) { firstFailure = ex; }
                });
                firstEntered = firstPermissions.TemporaryWriteEntered.Wait(2000);
                if (firstEntered)
                {
                    secondWriter = Task.Run(() =>
                    {
                        secondStarted.Set();
                        try { second.SaveCredential(Encoding.UTF8.GetBytes("second-credential")); }
                        catch (Exception ex) { secondFailure = ex; }
                    });
                    secondCallStarted = secondStarted.Wait(2000);
                    if (secondCallStarted)
                    {
                        secondCompletedEarly = Task.WhenAny(secondWriter, Task.Delay(500)).GetAwaiter().GetResult() == secondWriter;
                        secondEnteredEarly = secondPermissions.TemporaryWriteEntered.Wait(0);
                    }
                }
            }
            finally
            {
                firstPermissions.ReleaseTemporaryWrite.Set();
                if (firstWriter != null && secondWriter != null)
                    writersDrained = Task.WaitAll(new Task[] { firstWriter, secondWriter }, 10000);
                else if (firstWriter != null)
                    writersDrained = firstWriter.Wait(10000);
                secondStarted.Dispose();
            }

            Expect(firstEntered, "the first writer never reached the gated critical section");
            Expect(secondCallStarted, "the second writer never started");
            Expect(!secondCompletedEarly, "the second writer completed instead of waiting for the first writer");
            Expect(!secondEnteredEarly, "the second writer entered the critical section before release");
            Expect(writersDrained, "the writers did not finish after the first writer was released");
            Expect(firstFailure == null, "the first gated writer failed: " + firstFailure);
            Expect(secondFailure == null, "the second serialized writer failed: " + secondFailure);
            Expect(secondPermissions.TemporaryWriteEntered.Wait(0), "the second writer never entered after release");
            Expect(SameBytes(File.ReadAllBytes(first.CredentialPath), Encoding.UTF8.GetBytes("second-credential")),
                "the serialized writers did not publish the second credential last");
            ExpectNoTemporaryFiles(first.MachineConfigRoot);
        }
    }

    private static void Kylin_WindowsExternalLockRejectsConcurrentWriter()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_WindowsExternalLockRejectsConcurrentWriter requires Windows sharing semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore first = new KylinPolicyStore(new FakePosixPermissions());
            KylinPolicyStore second = new KylinPolicyStore(new FakePosixPermissions());
            first.SavePolicy("before-lock");
            Directory.CreateDirectory(first.MachineDataRoot);
            FileStream held = new FileStream(first.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            try
            {
                held.Lock(0, 1);
                Exception writerFailure = null;
                Task writer = Task.Run(() =>
                {
                    try { second.SavePolicy("concurrent-write"); }
                    catch (Exception ex) { writerFailure = ex; }
                });
                bool completed = writer.Wait(2000);
                if (!completed)
                {
                    held.Dispose();
                    writer.Wait(2000);
                }
                Expect(completed, "the concurrent writer did not finish while the Windows external handle was held");
                Expect(writerFailure is IOException, "the Windows external-handle lock did not reject the writer");
                Expect(File.ReadAllText(first.PolicyPath, Encoding.UTF8) == "before-lock",
                    "a rejected concurrent writer changed the policy");
            }
            finally { held.Dispose(); }

            second.SavePolicy("after-lock");
            Expect(File.ReadAllText(first.PolicyPath, Encoding.UTF8) == "after-lock",
                "the Windows lock file was not usable after the external handle was released");
        }
    }

    private static void Kylin_PolicyStoreFailurePreservesCredential()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            byte[] original = Encoding.UTF8.GetBytes("original-test-credential");
            store.SaveCredential(original);
            permissions.FailNextTemporaryWrite = true;
            ExpectThrows<IOException>(() => store.SaveCredential(Encoding.UTF8.GetBytes("replacement-test-credential")),
                "an injected credential write failure was not propagated");
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), original),
                "a failed atomic replacement damaged the previous credential");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), Encoding.UTF8.GetBytes(CredentialSentinel)),
                "the store did not recover after the injected failure");
        }
    }

    private static void Kylin_WindowsReplaceFailurePreservesCredential()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("NOT_RUN Kylin_WindowsReplaceFailurePreservesCredential requires Windows replacement semantics");
            return;
        }

        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            FakePosixPermissions permissions = new FakePosixPermissions();
            KylinPolicyStore store = new KylinPolicyStore(permissions);
            byte[] original = Encoding.UTF8.GetBytes("original-credential-before-replace-failure");
            store.SaveCredential(original);
            int requestsBeforeFailure = permissions.Requests.Count;
            FileStream held = new FileStream(store.CredentialPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            try
            {
                Exception replaceFailure = ExpectThrows<Exception>(
                    () => store.SaveCredential(Encoding.UTF8.GetBytes("replacement-after-flush")),
                    "the locked destination did not fail at File.Move");
                Expect(replaceFailure is IOException || replaceFailure is UnauthorizedAccessException,
                    "File.Move failed with an unexpected exception: " + replaceFailure.GetType().Name);
                Expect(permissions.Requests.Count == requestsBeforeFailure + 2,
                    "replacement failed before both destination and temporary chmod requests completed");
                Expect(permissions.Requests[requestsBeforeFailure].Path == store.CredentialPath
                    && permissions.Requests[requestsBeforeFailure + 1].Path.EndsWith(".tmp", StringComparison.Ordinal),
                    "replacement did not proceed through temporary-file setup before File.Move");
                ExpectNoTemporaryFiles(store.MachineConfigRoot);
            }
            finally { held.Dispose(); }

            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), original),
                "File.Move failure damaged the original credential bytes");
            ExpectNoTemporaryFiles(store.MachineConfigRoot);
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), Encoding.UTF8.GetBytes(CredentialSentinel)),
                "the store did not recover after the File.Move failure");
        }
    }

    private static void Kylin_SelfCheckOutputsCapabilityTruth()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            store.SaveCredential(Encoding.UTF8.GetBytes(CredentialSentinel));
            Expect(SameBytes(File.ReadAllBytes(store.CredentialPath), Encoding.UTF8.GetBytes(CredentialSentinel)),
                "the self-check fixture did not persist its credential sentinel");

            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();
            KylinCapabilities expected = KylinCapabilities.Probe();
            int exit = KylinClientCore.Run(new string[] { "--self-check" }, output, error);
            string json = output.ToString();
            Expect(exit == 0 && error.ToString().Length == 0, "--self-check failed");
            using (JsonDocument document = JsonDocument.Parse(json))
            {
                JsonElement root = document.RootElement;
                Expect(root.ValueKind == JsonValueKind.Object, "self-check did not emit one JSON object");
                HashSet<string> fields = new HashSet<string>(StringComparer.Ordinal);
                foreach (JsonProperty property in root.EnumerateObject())
                    Expect(fields.Add(property.Name), "self-check emitted a duplicate JSON field: " + property.Name);
                Expect(fields.Count == 7 && fields.SetEquals(new string[]
                {
                    "OS", "arch", "displayServer", "wdaEffective", "supported", "degraded", "reason"
                }), "self-check did not emit exactly the seven capability fields");
                Expect(root.GetProperty("OS").GetString() == expected.OS, "self-check OS differed from Probe");
                Expect(root.GetProperty("arch").GetString() == expected.Arch, "self-check arch differed from Probe");
                Expect(root.GetProperty("displayServer").GetString() == "x11"
                    && root.GetProperty("displayServer").GetString() == expected.DisplayServer,
                    "self-check displayServer differed from the x11 fixture/Probe");
                Expect(!root.GetProperty("wdaEffective").GetBoolean() && !expected.WdaEffective,
                    "self-check did not explicitly disable WDA");
                Expect(root.GetProperty("supported").GetBoolean() == expected.Supported,
                    "self-check supported differed from Probe");
                Expect(root.GetProperty("degraded").GetBoolean() == expected.Degraded,
                    "self-check degraded differed from Probe");
                Expect(root.GetProperty("reason").GetString() == expected.Reason,
                    "self-check reason differed from Probe");
            }
            Expect(json.IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0
                && error.ToString().IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0,
                "self-check emitted credential material on stdout or stderr");

            output.GetStringBuilder().Clear();
            exit = KylinClientCore.Run(new string[] { "--version" }, output, error);
            Expect(exit == 0 && output.ToString().IndexOf("NetGuardKylinClient", StringComparison.Ordinal) >= 0,
                "--version did not identify the native client");
        }
    }

    private static TestEntry[] RegisteredTests()
    {
        return new TestEntry[]
        {
            new TestEntry("Kylin_CapabilitiesRejectLoongArchAndWayland", Kylin_CapabilitiesRejectLoongArchAndWayland),
            new TestEntry("Kylin_PolicyStoreAtomicWriteAndCredentialAcl", Kylin_PolicyStoreAtomicWriteAndCredentialAcl),
            new TestEntry("Kylin_UserAndMachineRootsNeverUseSystemProfile", Kylin_UserAndMachineRootsNeverUseSystemProfile),
            new TestEntry("Kylin_PackageContainsNoSecret", Kylin_PackageContainsNoSecret),
            new TestEntry("Kylin_PackagePublicationFailureCleansTemporaryFiles", Kylin_PackagePublicationFailureCleansTemporaryFiles),
            new TestEntry("Kylin_MissingCredentialUsesSafeBaselineWithoutWatch", Kylin_MissingCredentialUsesSafeBaselineWithoutWatch),
            new TestEntry("Kylin_InvalidUtf8PolicyUsesSafeBaseline", Kylin_InvalidUtf8PolicyUsesSafeBaseline),
            new TestEntry("Kylin_PolicyStoreSerializesSameProcessWriters", Kylin_PolicyStoreSerializesSameProcessWriters),
            new TestEntry("Kylin_WindowsExternalLockRejectsConcurrentWriter", Kylin_WindowsExternalLockRejectsConcurrentWriter),
            new TestEntry("Kylin_PolicyStoreFailurePreservesCredential", Kylin_PolicyStoreFailurePreservesCredential),
            new TestEntry("Kylin_WindowsReplaceFailurePreservesCredential", Kylin_WindowsReplaceFailurePreservesCredential),
            new TestEntry("Kylin_SelfCheckOutputsCapabilityTruth", Kylin_SelfCheckOutputsCapabilityTruth),
            new TestEntry("EvidenceCrypto_LegacyGoldenDecrypts", EvidenceCryptoContractTests.LegacyGoldenDecrypts),
            new TestEntry("EvidenceCrypto_InvalidBlobsPreserveLegacyErrors", EvidenceCryptoContractTests.InvalidBlobsPreserveLegacyErrors),
            new TestEntry("EvidenceCrypto_NullIvGeneratesRandomPerMessage", EvidenceCryptoContractTests.NullIvGeneratesRandomPerMessage)
        };
    }

    private static int Main(string[] args)
    {
        string filter = args != null && args.Length == 2 && args[0] == "--filter" ? args[1] : null;
        if (args != null && args.Length != 0 && filter == null)
        {
            Console.WriteLine("Usage: NetGuardKylinClientTests [--filter substring]");
            return 2;
        }

        TestEntry[] tests = RegisteredTests();
        int selected = 0;
        int passed = 0;
        int failed = 0;
        for (int i = 0; i < tests.Length; i++)
        {
            if (filter != null && tests[i].Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0) continue;
            selected++;
            try
            {
                tests[i].Body();
                passed++;
                Console.WriteLine("PASS " + tests[i].Name);
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine("FAIL " + tests[i].Name + ": " + ex.GetType().Name + ": " + ex.Message);
            }
        }
        if (selected == 0)
        {
            Console.WriteLine("Zero matching tests: " + filter);
            return 2;
        }
        Console.WriteLine("NET8_KYLIN_CLIENT_TESTS=" + passed + " FAILURES=" + failed);
        return failed == 0 ? 0 : 1;
    }
}
