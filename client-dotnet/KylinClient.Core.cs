using System;
using System.IO;
using System.Text.Json;

namespace NetGuard.Kylin
{
    /// <summary>Entry point for the native headless client core.</summary>
    public static class KylinClientCore
    {
        public static int Main(string[] args)
        {
            return Run(args, Console.Out, Console.Error);
        }

        public static int Run(string[] args, TextWriter output, TextWriter error)
        {
            if (output == null) throw new ArgumentNullException("output");
            if (error == null) throw new ArgumentNullException("error");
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
                    reason = capabilities.Reason
                }));
                return 0;
            }
            if (args != null && args.Length == 1 && args[0] == "--version")
            {
                Version version = typeof(KylinClientCore).Assembly.GetName().Version;
                output.WriteLine("NetGuardKylinClient " + (version == null ? "unknown" : version.ToString()));
                return 0;
            }

            error.WriteLine("Usage: NetGuardKylinClient --self-check | --version");
            return 2;
        }
    }
}
