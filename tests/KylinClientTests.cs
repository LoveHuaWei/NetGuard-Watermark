using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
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

    private static void ExpectNoTemporaryFiles(string directory)
    {
        if (!Directory.Exists(directory)) return;
        string[] files = Directory.GetFiles(directory, "*.tmp", SearchOption.TopDirectoryOnly);
        Expect(files.Length == 0, "atomic write left a temporary file behind");
    }

    private static void Kylin_CapabilitiesRejectLoongArchAndWayland()
    {
        KylinCapabilities loongArch = KylinCapabilities.Probe("linux", "loongarch64", "x11");
        Expect(!loongArch.Supported && loongArch.Degraded, "LoongArch was not explicitly rejected");
        Expect(!loongArch.WdaEffective, "LoongArch unexpectedly enabled WDA");

        KylinCapabilities mips = KylinCapabilities.Probe("linux", "mips64el", "x11");
        Expect(!mips.Supported && mips.Degraded, "MIPS was not explicitly rejected");
        Expect(!mips.WdaEffective, "MIPS unexpectedly enabled WDA");

        KylinCapabilities wayland = KylinCapabilities.Probe("linux", "arm64", "wayland");
        Expect(wayland.Degraded, "Wayland was not marked degraded");
        Expect(!wayland.WdaEffective, "Wayland unexpectedly enabled WDA");

        KylinCapabilities unknown = KylinCapabilities.Probe("linux", "arm64", "");
        Expect(unknown.Degraded && unknown.DisplayServer == "unknown", "unknown display server was not degraded");
        Expect(!unknown.WdaEffective, "unknown display server unexpectedly enabled WDA");

        KylinCapabilities x11 = KylinCapabilities.Probe("linux", "arm64", "x11");
        Expect(x11.Supported && !x11.Degraded, "Linux ARM64 X11 should be the non-degraded target");
        Expect(!x11.WdaEffective, "WDA must remain ineffective on every Kylin capability report");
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

    private static void Kylin_MissingCredentialUsesSafeBaselineWithoutWatch()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore store = new KylinPolicyStore(new FakePosixPermissions());
            Expect(!store.HasProvisionedCredential, "a default credential appeared in an empty install root");
            Expect(!store.CanEnterWatch, "an unprovisioned client was allowed to enter Watch");
            Expect(store.LoadPolicy() == KylinPolicyStore.SafeBaseline, "missing credentials did not select SafeBaseline");

            store.SavePolicy("previous-user-policy");
            Expect(store.LoadPolicy() == KylinPolicyStore.SafeBaseline,
                "an unprovisioned client consumed cached policy instead of SafeBaseline");
            Expect(!store.CanEnterWatch, "a cached policy substituted for provisioning");
            Expect(!File.Exists(store.CredentialPath), "a policy write generated a credential");
        }
    }

    private static void Kylin_PolicyStoreLockRejectsConcurrentWriter()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            KylinPolicyStore first = new KylinPolicyStore(new FakePosixPermissions());
            KylinPolicyStore second = new KylinPolicyStore(new FakePosixPermissions());
            first.SavePolicy("before-lock");
            Directory.CreateDirectory(first.MachineDataRoot);
            FileStream held = new FileStream(first.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            try
            {
                if (OperatingSystem.IsMacOS())
                    throw new PlatformNotSupportedException("this lock fixture supports Kylin/Linux and Windows only");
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
                Expect(completed, "the concurrent writer did not finish after the lock was released");
                Expect(writerFailure is IOException, "the concurrent writer was not rejected by the real file lock");
                Expect(File.ReadAllText(first.PolicyPath, Encoding.UTF8) == "before-lock",
                    "a rejected concurrent writer changed the policy");
            }
            finally { held.Dispose(); }

            second.SavePolicy("after-lock");
            Expect(File.ReadAllText(first.PolicyPath, Encoding.UTF8) == "after-lock",
                "the lock was not released for a later writer");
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

    private static void Kylin_SelfCheckOutputsCapabilityTruth()
    {
        using (IsolatedInstall isolated = new IsolatedInstall())
        {
            StringWriter output = new StringWriter();
            StringWriter error = new StringWriter();
            int exit = KylinClientCore.Run(new string[] { "--self-check" }, output, error);
            string json = output.ToString();
            Expect(exit == 0 && error.ToString().Length == 0, "--self-check failed");
            Expect(json.IndexOf("\"OS\":", StringComparison.Ordinal) >= 0, "self-check omitted OS");
            Expect(json.IndexOf("\"arch\":", StringComparison.Ordinal) >= 0, "self-check omitted arch");
            Expect(json.IndexOf("\"displayServer\":\"x11\"", StringComparison.Ordinal) >= 0,
                "self-check omitted the detected display server");
            Expect(json.IndexOf("\"wdaEffective\":false", StringComparison.Ordinal) >= 0,
                "self-check did not explicitly disable WDA");
            Expect(json.IndexOf(CredentialSentinel, StringComparison.Ordinal) < 0, "self-check emitted credential material");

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
            new TestEntry("Kylin_MissingCredentialUsesSafeBaselineWithoutWatch", Kylin_MissingCredentialUsesSafeBaselineWithoutWatch),
            new TestEntry("Kylin_PolicyStoreLockRejectsConcurrentWriter", Kylin_PolicyStoreLockRejectsConcurrentWriter),
            new TestEntry("Kylin_PolicyStoreFailurePreservesCredential", Kylin_PolicyStoreFailurePreservesCredential),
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
                if (tests[i].Name.StartsWith("Kylin_", StringComparison.Ordinal))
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
