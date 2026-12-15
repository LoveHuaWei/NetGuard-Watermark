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

            error.WriteLine("Usage: NetGuardKylinClient --self-check | --version | --daemon");
            return 2;
        }
    }
}
