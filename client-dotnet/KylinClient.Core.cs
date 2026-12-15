using System;
using System.IO;
using System.Text.Json;
using System.Threading;

namespace NetGuard.Kylin
{
    /// <summary>Entry point for the native headless client core.</summary>
    public static class KylinClientCore
    {
        public static int Main(string[] args)
        {
            return Run(args, Console.Out, Console.Error);
        }

        internal static string ProbeCredentialStatus(
            Func<string> homeResolver = null, Func<string> userProfileResolver = null)
        {
            try
            {
                if (homeResolver == null)
                    homeResolver = () => Environment.GetEnvironmentVariable("HOME");
                if (userProfileResolver == null)
                    userProfileResolver = () => Environment.GetEnvironmentVariable("USERPROFILE");
                if (string.IsNullOrWhiteSpace(homeResolver())
                    && string.IsNullOrWhiteSpace(userProfileResolver()))
                    return "unknown";

                KylinPolicyStore store = new KylinPolicyStore(new NativePosixPermissions());
                return store.HasProvisionedCredential ? "provisioned" : "missing";
            }
            catch (Exception)
            {
                return "unknown";
            }
        }

        public static int Run(string[] args, TextWriter output, TextWriter error)
        {
            if (output == null) throw new ArgumentNullException("output");
            if (error == null) throw new ArgumentNullException("error");
            if (args != null && args.Length == 1 && args[0] == "--daemon")
            {
                using (CancellationTokenSource cancellation = new CancellationTokenSource())
                {
                    ConsoleCancelEventHandler cancel = (sender, eventArgs) =>
                    {
                        eventArgs.Cancel = true;
                        cancellation.Cancel();
                    };
                    Console.CancelKeyPress += cancel;
                    try
                    {
                        KylinPolicyStore store = KylinWatermarkDaemon.CreateDefaultStore();
                        KylinX11ScreenFactory screens = new KylinX11ScreenFactory();
                        KylinEvidenceVault vault = new KylinEvidenceVault(store,
                            new NativePosixPermissions(), () => DateTime.Now, null);
                        KylinWatermarkDaemon daemon = new KylinWatermarkDaemon(store,
                            new KylinServerEndpointFileSource(store),
                            new KylinApmTransportFactory(new KylinWatchTimeStore(store)),
                            new LogindSessionSource(), new KylinLoginPageResolver(),
                            screens, () => Environment.MachineName,
                            () => DateTime.Now, error.WriteLine,
                            new KylinX11Capture(() => screens.Current), vault,
                            new KylinX11ClipboardForwarder(() => screens.Current));
                        return daemon.Run(cancellation.Token);
                    }
                    finally
                    {
                        Console.CancelKeyPress -= cancel;
                    }
                }
            }
            if (args != null && (args.Length == 1 || args.Length == 2) && args[0] == "--export-evidence")
                return ExportEvidence(args.Length == 2 ? args[1] : null, output, error);
            if (args != null && args.Length == 1 && args[0] == "--self-check")
            {
                KylinCapabilities capabilities = KylinCapabilities.Probe();
                output.WriteLine(JsonSerializer.Serialize(new
                {
                    OS = capabilities.OS,
                    arch = capabilities.Arch,
                    displayServer = capabilities.DisplayServer,
                    wdaEffective = capabilities.WdaEffective,
                    supported = capabilities.Supported,
                    degraded = capabilities.Degraded,
                    reason = capabilities.Reason,
                    x11Libraries = OperatingSystem.IsLinux() ? "not_run" : "n/a-linux-only",
                    evidenceKey = string.IsNullOrWhiteSpace(KylinBakedConfig.UninstallKeyHash) ? "missing" : "baked",
                    credential = ProbeCredentialStatus(),
                    daemon = "available"
                }));
                return 0;
            }
            if (args != null && args.Length == 1 && args[0] == "--version")
            {
                Version version = typeof(KylinClientCore).Assembly.GetName().Version;
                output.WriteLine("NetGuardKylinClient " + (version == null ? "unknown" : version.ToString()));
                return 0;
            }

            error.WriteLine("Usage: NetGuardKylinClient --self-check | --version | --daemon | --export-evidence [outDir]");
            return 2;
        }

        private static int ExportEvidence(string requestedOutDir, TextWriter output, TextWriter error)
        {
            string outDir;
            string vaultRoot;
            string[] files;
            try
            {
                KylinPolicyStore store = new KylinPolicyStore(new NativePosixPermissions());
                vaultRoot = Path.Combine(store.MachineDataRoot, "vault");
                outDir = requestedOutDir;
                if (string.IsNullOrWhiteSpace(outDir))
                {
                    string home = Environment.GetEnvironmentVariable("HOME");
                    if (string.IsNullOrWhiteSpace(home))
                        home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (string.IsNullOrWhiteSpace(home))
                    {
                        error.WriteLine("[export-evidence] a caller HOME is required for the default output directory");
                        return 22;
                    }
                    outDir = Path.Combine(home, "Desktop", "NetGuard取证_"
                        + DateTime.Now.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture));
                }
                outDir = Path.GetFullPath(outDir);
                if (!Directory.Exists(vaultRoot))
                {
                    error.WriteLine("[export-evidence] vault is missing or contains no .ngs files");
                    return 21;
                }
                files = Directory.GetFiles(vaultRoot, "*.ngs", SearchOption.AllDirectories);
            }
            catch (Exception ex)
            {
                error.WriteLine("[export-evidence] " + ex.Message);
                return 22;
            }

            if (files.Length == 0)
            {
                error.WriteLine("[export-evidence] vault is missing or contains no .ngs files");
                return 21;
            }
            Array.Sort(files, StringComparer.OrdinalIgnoreCase);
            byte[] key = KylinEvidenceKeys.VaultKey();
            int exported = 0;
            int failed = 0;
            for (int i = 0; i < files.Length; i++)
            {
                string file = files[i];
                string relative = file.Substring(vaultRoot.TrimEnd(
                    Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Length)
                    .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                byte[] plaintext = null;
                string failure = null;
                try
                {
                    byte[] ciphertext = File.ReadAllBytes(file);
                    plaintext = NetGuard.Guard.EvidenceCrypto.Decrypt(ciphertext, key, out failure);
                }
                catch (Exception ex) { failure = ex.Message; }
                if (plaintext == null)
                {
                    failed++;
                    error.WriteLine("[export-evidence] failed " + relative + ": " + (failure ?? "decrypt failed"));
                    continue;
                }

                try
                {
                    string destination = Path.Combine(outDir, Path.ChangeExtension(relative, ".png"));
                    Directory.CreateDirectory(Path.GetDirectoryName(destination));
                    File.WriteAllBytes(destination, plaintext);
                    exported++;
                    output.WriteLine("[export-evidence] " + relative + " -> " + destination);
                }
                catch (Exception ex)
                {
                    failed++;
                    error.WriteLine("[export-evidence] failed " + relative + ": " + ex.Message);
                }
            }

            output.WriteLine("[export-evidence] exported=" + exported + " failed=" + failed + " outDir=" + outDir);
            if (exported == 0)
                error.WriteLine("[export-evidence] no evidence could be decrypted and exported");
            return exported > 0 ? 0 : 22;
        }
    }
}
